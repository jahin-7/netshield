package response

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/jahin-7/netshield/internal/execx"
)

// Domains enforces domain blocks. The DNS filter implements it; a domain
// action only takes effect once its configuration is applied.
type Domains interface {
	Deny(now time.Time, domain, reason string, expires time.Time) (int64, error)
	Remove(now time.Time, id int64) error
}

// Manager is the policy service.
type Manager struct {
	DB      *DB
	Run     execx.Runner
	Cfg     *Config
	Guard   *Guard
	Domains Domains                                       // nil: domain blocks are unavailable
	Alerts  func(id int64) bool                           // nil: source alert ids are not checked
	Now     func() time.Time                              // defaults to time.Now
	Neigh   func(ctx context.Context) ([]Neighbor, error) // defaults to `ip -4 neigh`
}

// Request describes a proposed action.
type Request struct {
	Kind        string
	Target      string // network, device address or MAC (quarantine), domain
	Reason      string
	SourceAlert int64
	TTL         time.Duration // 0: the configured default
	Actor       string
}

var macRe = regexp.MustCompile(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

// Propose validates a request and stores it as pending. Nothing is enforced.
func (m *Manager) Propose(ctx context.Context, r Request) (*Action, error) {
	now := m.now()
	if r.Actor == "" {
		return nil, errors.New("an actor (who is asking) is required")
	}
	if strings.TrimSpace(r.Reason) == "" || len(r.Reason) > 200 || strings.ContainsAny(r.Reason, "\n\r\x00") {
		return nil, errors.New("a reason of at most 200 characters on one line is required")
	}
	ttl := r.TTL
	if ttl == 0 {
		ttl = time.Duration(m.Cfg.DefaultTTLSeconds) * time.Second
	}
	if ttl < time.Minute || ttl > time.Duration(m.Cfg.MaxTTLSeconds)*time.Second {
		return nil, fmt.Errorf("expiry must be between 1m and %s: every action expires", time.Duration(m.Cfg.MaxTTLSeconds)*time.Second)
	}
	if r.SourceAlert != 0 && m.Alerts != nil && !m.Alerts(r.SourceAlert) {
		return nil, fmt.Errorf("source alert %d does not exist", r.SourceAlert)
	}
	if n, err := m.DB.CountOpen(); err != nil {
		return nil, err
	} else if n >= m.Cfg.MaxActive {
		return nil, fmt.Errorf("%d actions are already active or pending (limit %d)", n, m.Cfg.MaxActive)
	}
	a := &Action{Kind: r.Kind, Status: StatusPending, Reason: r.Reason, SourceAlert: r.SourceAlert,
		TTLSeconds: int(ttl.Seconds()), RequestedBy: r.Actor, CreatedAt: now}
	open, err := m.DB.List(1<<30, StatusActive, StatusPending)
	if err != nil {
		return nil, err
	}
	switch r.Kind {
	case KindIP:
		p, err := ParseTarget(r.Target)
		if err != nil {
			return nil, err
		}
		if err := m.Guard.CheckBlock(p, m.Cfg); err != nil {
			return nil, err
		}
		for _, o := range open {
			if op, err := netip.ParsePrefix(o.Target); o.Kind == KindIP && err == nil && op.Overlaps(p) {
				return nil, fmt.Errorf("%s overlaps open action #%d (%s); lift or reject that first", p, o.ID, o.Target)
			}
		}
		a.Target = p.String()
	case KindQuarantine:
		if err := m.resolveDevice(ctx, a, r.Target); err != nil {
			return nil, err
		}
		for _, o := range open {
			if o.Kind == KindQuarantine && ((a.IP != "" && o.IP == a.IP) || (a.MAC != "" && o.MAC == a.MAC)) {
				return nil, fmt.Errorf("device is already covered by open action #%d", o.ID)
			}
		}
	case KindDomain:
		if m.Domains == nil {
			return nil, errors.New("domain blocks need the DNS filter, which is not configured")
		}
		d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Target), "."))
		if !validDomain(d) {
			return nil, fmt.Errorf("%q is not a valid domain", r.Target)
		}
		a.Target = d
	default:
		return nil, fmt.Errorf("unknown action kind %q", r.Kind)
	}
	if err := m.DB.insert(a); err != nil {
		return nil, err
	}
	id, err := m.DB.Audit(now, r.Actor, "propose", a.ID, a)
	if err != nil {
		return nil, err
	}
	a.AuditID = id
	return a, m.DB.setAudit(a.ID, id)
}

var domRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func validDomain(d string) bool { return len(d) <= 253 && domRe.MatchString(d) }

// Approve enforces a pending action. If enforcement fails the action is
// marked failed and nothing stays half-applied.
func (m *Manager) Approve(ctx context.Context, id int64, actor string) (*Action, error) {
	if actor == "" {
		return nil, errors.New("an actor (who approves) is required")
	}
	a, err := m.DB.Get(id)
	if err != nil {
		return nil, err
	}
	if a.Status != StatusPending {
		return nil, fmt.Errorf("%s is %s, not pending", a, a.Status)
	}
	now := m.now()
	// Re-check against the current protection list: it may have changed
	// since the proposal was made.
	switch a.Kind {
	case KindIP:
		p, _ := netip.ParsePrefix(a.Target)
		if err := m.Guard.CheckBlock(p, m.Cfg); err != nil {
			return nil, err
		}
	case KindQuarantine:
		if err := m.resolveDevice(ctx, a, firstNonEmpty(a.IP, a.MAC)); err != nil {
			return nil, err
		}
	}
	a.Status, a.ApprovedBy, a.ApprovedAt = StatusActive, actor, now
	a.ExpiresAt = now.Add(time.Duration(a.TTLSeconds) * time.Second)
	if a.Kind == KindDomain {
		rid, err := m.Domains.Deny(now, a.Target, fmt.Sprintf("response #%d: %s", a.ID, a.Reason), a.ExpiresAt)
		if err != nil {
			return m.fail(a, actor, now, err)
		}
		a.DNSRule = rid
	}
	if err := m.DB.activate(a); err != nil {
		return nil, err
	}
	if _, err := m.install(ctx); err != nil {
		// Nothing was enforced; undo the database so it still matches the firewall.
		if a.DNSRule != 0 {
			_ = m.Domains.Remove(now, a.DNSRule)
		}
		return m.fail(a, actor, now, err)
	}
	_, err = m.DB.Audit(now, actor, "approve", a.ID, map[string]any{"expires": a.ExpiresAt, "mac": a.MAC, "ip": a.IP})
	return a, err
}

func (m *Manager) fail(a *Action, actor string, now time.Time, cause error) (*Action, error) {
	_ = m.DB.setStatus(a.ID, StatusFailed, now, "enforcement failed", cause.Error())
	_, _ = m.DB.Audit(now, actor, "enforce-failed", a.ID, map[string]string{"error": cause.Error()})
	a.Status = StatusFailed
	return a, fmt.Errorf("could not enforce %s (nothing is blocked): %w", a, cause)
}

// Reject closes a pending action without enforcing it.
func (m *Manager) Reject(id int64, actor, why string) error {
	a, err := m.DB.Get(id)
	if err != nil {
		return err
	}
	if a.Status != StatusPending {
		return fmt.Errorf("%s is %s, not pending", a, a.Status)
	}
	now := m.now()
	if err := m.DB.setStatus(id, StatusRejected, now, why, ""); err != nil {
		return err
	}
	_, err = m.DB.Audit(now, actor, "reject", id, map[string]string{"why": why})
	return err
}

// Lift ends an active action immediately. If the firewall cannot be updated
// the action stays active (it is still enforced) and the error says so.
func (m *Manager) Lift(ctx context.Context, id int64, actor, why string) error {
	a, err := m.DB.Get(id)
	if err != nil {
		return err
	}
	if a.Status != StatusActive && a.Status != StatusPending {
		return fmt.Errorf("%s is %s, nothing to lift", a, a.Status)
	}
	now := m.now()
	prev := a.Status
	if err := m.DB.setStatus(id, StatusLifted, now, why, ""); err != nil {
		return err
	}
	if prev == StatusActive {
		if _, err := m.install(ctx); err != nil {
			_ = m.DB.setStatus(id, StatusActive, now, "", "")
			return fmt.Errorf("could not update the firewall; %s is still enforced: %w", a, err)
		}
		if a.Kind == KindDomain && a.DNSRule != 0 {
			if err := m.Domains.Remove(now, a.DNSRule); err != nil {
				_, _ = m.DB.Audit(now, actor, "domain-remove-failed", id, map[string]string{"error": err.Error()})
			}
		}
	}
	_, err = m.DB.Audit(now, actor, "lift", id, map[string]string{"why": why})
	return err
}

// Result reports what a reconcile did.
type Result struct {
	Expired int      `json:"expired"`
	Ended   []string `json:"ended,omitempty"` // lifted because the target became protected
	Updated int      `json:"ip_updated"`
	Active  int      `json:"active"`
}

// Reconcile is safe to run at any time and on a timer. It ends expired
// actions, ends any that now overlap the protected list, follows quarantined
// devices that changed address, and reloads the firewall table from the
// database so a missing or stale table is repaired.
func (m *Manager) Reconcile(ctx context.Context) (*Result, error) {
	now := m.now()
	act, err := m.DB.Active()
	if err != nil {
		return nil, err
	}
	res := &Result{}
	var neigh []Neighbor
	if m.hasQuarantine(act) {
		if neigh, err = m.neighbors(ctx); err != nil {
			neigh = nil // keep enforcing with the addresses we have
		}
	}
	for _, a := range act {
		switch {
		case !a.ExpiresAt.After(now):
			_ = m.DB.setStatus(a.ID, StatusExpired, now, "expired", "")
			_, _ = m.DB.Audit(now, "system", "expire", a.ID, nil)
			if a.Kind == KindDomain && a.DNSRule != 0 {
				_ = m.Domains.Remove(now, a.DNSRule) // may already have expired itself
			}
			res.Expired++
		case a.Kind == KindIP:
			p, _ := netip.ParsePrefix(a.Target)
			if err := m.Guard.CheckBlock(p, m.Cfg); err != nil {
				_ = m.DB.setStatus(a.ID, StatusLifted, now, "target is now protected", "")
				_, _ = m.DB.Audit(now, "system", "lift-protected", a.ID, map[string]string{"why": err.Error()})
				res.Ended = append(res.Ended, a.String())
			}
		case a.Kind == KindQuarantine:
			if ip, ok := ipForMAC(neigh, a.MAC); ok && ip != a.IP {
				if addr, err := netip.ParseAddr(ip); err == nil && m.Guard.CheckQuarantine(addr) == nil {
					_ = m.DB.setIP(a.ID, ip)
					_, _ = m.DB.Audit(now, "system", "device-address-changed", a.ID, map[string]string{"from": a.IP, "to": ip})
					res.Updated++
				}
			}
			if addr, err := netip.ParseAddr(a.IP); err == nil && a.IP != "" {
				if err := m.Guard.CheckQuarantine(addr); err != nil {
					_ = m.DB.setStatus(a.ID, StatusLifted, now, "device is now protected", "")
					_, _ = m.DB.Audit(now, "system", "lift-protected", a.ID, map[string]string{"why": err.Error()})
					res.Ended = append(res.Ended, a.String())
				}
			}
		}
	}
	n, err := m.install(ctx)
	res.Active = n
	return res, err
}

func (m *Manager) hasQuarantine(act []Action) bool {
	for _, a := range act {
		if a.Kind == KindQuarantine && a.MAC != "" {
			return true
		}
	}
	return false
}

// install loads the table from the database's active actions.
func (m *Manager) install(ctx context.Context) (int, error) {
	act, err := m.DB.Active()
	if err != nil {
		return 0, err
	}
	var n int
	for _, a := range act {
		if a.Kind != KindDomain {
			n++
		}
	}
	if n == 0 {
		// Nothing to enforce: observe-only means no table at all.
		_, err := m.Run.Run(ctx, Flush(), "nft", "-f", "-")
		return 0, err
	}
	script := Compile(act, m.protectedElems(), m.now())
	if _, err := m.Run.Run(ctx, script, "nft", "-f", "-"); err != nil {
		return 0, fmt.Errorf("load %s: %w", Table, err)
	}
	return n, nil
}

// protectedElems returns the protected prefixes with nested ones removed, so
// the interval set has no overlaps.
func (m *Manager) protectedElems() []string {
	all := m.Guard.Protected()
	var out []string
	for i, p := range all {
		covered := false
		for j, q := range all {
			if i != j && q.Bits() <= p.Bits() && q.Contains(p.Addr()) && (q != p || j < i) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, p.String())
		}
	}
	return out
}

// ReleaseAll is the emergency command: it removes the firewall table first
// (so enforcement ends even if the database is unusable), then ends every
// active action in the database.
func ReleaseAll(ctx context.Context, run execx.Runner) error {
	if _, err := run.Run(ctx, Flush(), "nft", "-f", "-"); err != nil {
		return fmt.Errorf("remove %s: %w", Table, err)
	}
	return nil
}

// ReleaseAll removes enforcement and ends all active actions.
func (m *Manager) ReleaseAll(ctx context.Context, actor string) (int, error) {
	if err := ReleaseAll(ctx, m.Run); err != nil {
		return 0, err
	}
	now := m.now()
	act, err := m.DB.Active()
	if err != nil {
		return 0, err
	}
	for _, a := range act {
		_ = m.DB.setStatus(a.ID, StatusLifted, now, "release-all", "")
		if a.Kind == KindDomain && a.DNSRule != 0 {
			_ = m.Domains.Remove(now, a.DNSRule)
		}
		_, _ = m.DB.Audit(now, actor, "lift", a.ID, map[string]string{"why": "release-all"})
	}
	_, err = m.DB.Audit(now, actor, "release-all", 0, map[string]int{"lifted": len(act)})
	return len(act), err
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
