package response

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jahin-7/netshield/internal/config"
	"github.com/jahin-7/netshield/internal/execx"
)

func gwConfig() *config.Config {
	return &config.Config{
		Version: 1, NAT: true, IPv6: "block",
		Interfaces: []config.Interface{
			{Name: "nsl-gw-wan", Role: config.RoleWAN, Address: "10.99.0.2/30", Gateway: "10.99.0.1"},
			{Name: "nsl-br0", Role: config.RoleLAN, Address: "10.99.1.1/24"},
		},
	}
}

func testCfg() *Config {
	return &Config{Version: 1, Protected: []string{"10.99.1.11", "10.99.100.10"},
		DefaultTTLSeconds: 3600, MaxTTLSeconds: 86400, MaxActive: 5, MinBlockPrefixLen: 24}
}

type env struct {
	m     *Manager
	fake  *execx.Fake
	clock time.Time
	neigh []Neighbor
	fail  bool
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db, err := OpenDB(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	e := &env{clock: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC),
		neigh: []Neighbor{{"10.99.1.11", "aa:aa:aa:aa:aa:11", "REACHABLE"}, {"10.99.1.12", "aa:aa:aa:aa:aa:12", "REACHABLE"}}}
	e.fake = &execx.Fake{Handler: func(c execx.Call) (string, error) {
		if e.fail && c.Name == "nft" {
			return "", errors.New("nft: simulated failure")
		}
		return "", nil
	}}
	g, err := NewGuard(gwConfig(), testCfg())
	if err != nil {
		t.Fatal(err)
	}
	e.m = &Manager{DB: db, Run: e.fake, Cfg: testCfg(), Guard: g,
		Now:   func() time.Time { return e.clock },
		Neigh: func(context.Context) ([]Neighbor, error) { return e.neigh, nil }}
	return e
}

func (e *env) nftCalls() int {
	n := 0
	for _, c := range e.fake.Calls {
		if c.Name == "nft" {
			n++
		}
	}
	return n
}

func (e *env) lastScript() string { return e.fake.Calls[len(e.fake.Calls)-1].Stdin }

func req(kind, target string) Request {
	return Request{Kind: kind, Target: target, Reason: "test", Actor: "owner"}
}

var ctx = context.Background()

func TestCompileTouchesOnlyItsOwnTable(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	out := Compile([]Action{
		{Kind: KindIP, Target: "203.0.113.0/28", Status: StatusActive, ExpiresAt: now.Add(90 * time.Second)},
		{Kind: KindQuarantine, IP: "10.99.1.12", MAC: "aa:aa:aa:aa:aa:12", Status: StatusActive, ExpiresAt: now.Add(10 * time.Second)},
		{Kind: KindIP, Target: "198.51.100.1/32", Status: StatusExpired, ExpiresAt: now.Add(time.Hour)},
		{Kind: KindIP, Target: "198.51.100.2/32", Status: StatusActive, ExpiresAt: now.Add(-time.Second)},
	}, []string{"10.99.1.1/32"}, now)
	for _, want := range []string{
		"add table ip netshield_resp\ndelete table ip netshield_resp",
		"elements = { 203.0.113.0/28 timeout 90s }",
		"elements = { 10.99.1.12 timeout 10s }",
		"elements = { aa:aa:aa:aa:aa:12 timeout 10s }",
		"elements = { 10.99.1.1/32 }",
		"hook forward priority -10",
		"ether saddr @q_macs udp dport 67 accept",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	for _, bad := range []string{"flush", "198.51.100", "table ip netshield {", "table inet", "queue"} {
		if strings.Contains(out, bad) {
			t.Errorf("unexpected %q in:\n%s", bad, out)
		}
	}
	// Protected hosts, and replies to what they started, are accepted before
	// any drop in both chains; new inbound traffic to them is not accepted.
	for _, chain := range strings.Split(out, "chain ")[1:] {
		first := strings.Index(chain, "drop")
		for _, rule := range []string{"ip saddr @protected accept", "ip daddr @protected ct state established,related accept"} {
			if i := strings.Index(chain, rule); i < 0 || i > first {
				t.Errorf("%q must come before the first drop:\n%s", rule, chain)
			}
		}
		if strings.Contains(chain, "ip daddr @protected accept") {
			t.Errorf("an unconditional accept to protected hosts would let blocked remotes in:\n%s", chain)
		}
	}
	if strings.Contains(Compile(nil, nil, now), "elements") {
		t.Error("empty sets must not carry an elements clause")
	}
}

func TestObserveOnlyByDefault(t *testing.T) {
	e := newEnv(t)
	if e.nftCalls() != 0 {
		t.Fatal("constructing the service must not run nft")
	}
	a, err := e.m.Propose(ctx, req(KindIP, "203.0.113.7"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != StatusPending || e.nftCalls() != 0 {
		t.Fatalf("a proposal must not enforce anything: %+v, %d nft calls", a, e.nftCalls())
	}
	act, _ := e.m.DB.Active()
	if len(act) != 0 {
		t.Fatal("nothing should be active")
	}
	if a.AuditID == 0 || a.Target != "203.0.113.7/32" {
		t.Fatalf("audit id / normalisation: %+v", a)
	}
	if ap, err := e.m.Approve(ctx, a.ID, "owner"); err != nil || ap.Status != StatusActive {
		t.Fatalf("%+v %v", ap, err)
	}
	if !strings.Contains(e.lastScript(), "203.0.113.7/32 timeout 3600s") {
		t.Errorf("approved block not loaded:\n%s", e.lastScript())
	}
	got, _ := e.m.DB.Get(a.ID)
	if got.Status != StatusActive || got.ApprovedBy != "owner" || !got.ExpiresAt.Equal(e.clock.Add(time.Hour)) {
		t.Fatalf("%+v", got)
	}
	if _, err := e.m.Approve(ctx, a.ID, "owner"); err == nil {
		t.Error("approving twice must fail")
	}
}

func TestRequestValidation(t *testing.T) {
	e := newEnv(t)
	bad := map[string]Request{
		"no reason":     {Kind: KindIP, Target: "203.0.113.7", Actor: "o"},
		"no actor":      {Kind: KindIP, Target: "203.0.113.7", Reason: "x"},
		"multiline":     {Kind: KindIP, Target: "203.0.113.7", Reason: "a\nb", Actor: "o"},
		"ttl too long":  {Kind: KindIP, Target: "203.0.113.7", Reason: "x", Actor: "o", TTL: 48 * time.Hour},
		"ttl too short": {Kind: KindIP, Target: "203.0.113.7", Reason: "x", Actor: "o", TTL: time.Second},
		"unknown kind":  {Kind: "nuke", Target: "x", Reason: "x", Actor: "o"},
		"ipv6":          {Kind: KindIP, Target: "2001:db8::1", Reason: "x", Actor: "o"},
		"host bits":     {Kind: KindIP, Target: "203.0.113.7/24", Reason: "x", Actor: "o"},
		"no dns filter": {Kind: KindDomain, Target: "evil.example", Reason: "x", Actor: "o"},
	}
	for name, r := range bad {
		if _, err := e.m.Propose(ctx, r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	e.m.Alerts = func(id int64) bool { return id == 7 }
	r := req(KindIP, "203.0.113.7")
	r.SourceAlert = 8
	if _, err := e.m.Propose(ctx, r); err == nil {
		t.Error("unknown source alert accepted")
	}
	r.SourceAlert = 7
	if a, err := e.m.Propose(ctx, r); err != nil || a.SourceAlert != 7 {
		t.Errorf("known source alert rejected: %v", err)
	}
}

func TestManagementLockoutPrevention(t *testing.T) {
	e := newEnv(t)
	refuse := []struct{ kind, target string }{
		{KindIP, "10.99.1.1"},       // the gateway itself
		{KindIP, "10.99.0.2"},       // its WAN address
		{KindIP, "10.99.0.1"},       // the upstream router
		{KindIP, "10.99.100.10"},    // protected list (upstream DNS)
		{KindIP, "10.99.100.0/24"},  // a network containing a protected address
		{KindIP, "10.99.1.0/24"},    // the whole LAN
		{KindIP, "10.99.1.50"},      // inside the LAN: use quarantine
		{KindIP, "0.0.0.0/0"},       // everything
		{KindIP, "0.0.0.0/1"},       // too broad
		{KindIP, "127.0.0.1"},       // loopback
		{KindIP, "224.0.0.251"},     // multicast
		{KindIP, "255.255.255.255"}, // broadcast
		{KindIP, "169.254.1.1"},     // link-local
		{KindIP, "203.0.0.0/16"},    // broader than the minimum prefix
		{KindQuarantine, "10.99.1.1"},
		{KindQuarantine, "10.99.1.11"}, // protected admin host
		{KindQuarantine, "10.99.1.0"},
		{KindQuarantine, "10.99.1.255"},
		{KindQuarantine, "203.0.113.5"}, // not a LAN device
	}
	for _, c := range refuse {
		if _, err := e.m.Propose(ctx, req(c.kind, c.target)); err == nil {
			t.Errorf("%s %s was accepted", c.kind, c.target)
		}
	}
	if e.nftCalls() != 0 {
		t.Error("refused requests must not reach the firewall")
	}
	// The admin host is also protected by hardware address, whatever IP it has.
	e.neigh = append(e.neigh, Neighbor{"10.99.1.99", "aa:aa:aa:aa:aa:11", "REACHABLE"})
	if _, err := e.m.Propose(ctx, req(KindQuarantine, "10.99.1.99")); err == nil || !strings.Contains(err.Error(), "protected host") {
		t.Errorf("same MAC as a protected host: %v", err)
	}
	// The administrator's own session address is protected when supplied.
	g, _ := NewGuard(gwConfig(), testCfg(), netip.MustParseAddr("10.99.1.77"))
	e.m.Guard = g
	if _, err := e.m.Propose(ctx, req(KindQuarantine, "10.99.1.77")); err == nil {
		t.Error("session address quarantined")
	}
}

func TestQuarantineResolvesBothAddresses(t *testing.T) {
	e := newEnv(t)
	a, err := e.m.Propose(ctx, req(KindQuarantine, "10.99.1.12"))
	if err != nil || a.MAC != "aa:aa:aa:aa:aa:12" || a.IP != "10.99.1.12" {
		t.Fatalf("by IP: %+v %v", a, err)
	}
	e.m.Reject(a.ID, "owner", "test")
	b, err := e.m.Propose(ctx, req(KindQuarantine, "AA:AA:AA:AA:AA:12"))
	if err != nil || b.IP != "10.99.1.12" {
		t.Fatalf("by MAC: %+v %v", b, err)
	}
	if _, err := e.m.Propose(ctx, req(KindQuarantine, "aa:aa:aa:aa:aa:77")); err == nil {
		t.Error("unseen MAC accepted")
	}
	if _, err := e.m.Propose(ctx, req(KindQuarantine, "10.99.1.12")); err == nil {
		t.Error("duplicate device accepted while open")
	}
	if _, err := e.m.Approve(ctx, b.ID, "owner"); err != nil {
		t.Fatal(err)
	}
	s := e.lastScript()
	if !strings.Contains(s, "10.99.1.12 timeout") || !strings.Contains(s, "aa:aa:aa:aa:aa:12 timeout") {
		t.Errorf("quarantine not loaded:\n%s", s)
	}
}

func TestOverlappingBlocksAndLimit(t *testing.T) {
	e := newEnv(t)
	a, _ := e.m.Propose(ctx, req(KindIP, "203.0.113.0/28"))
	if _, err := e.m.Propose(ctx, req(KindIP, "203.0.113.5")); err == nil {
		t.Error("overlap with a pending block accepted")
	}
	e.m.Reject(a.ID, "owner", "test")
	for i := 1; i <= 5; i++ {
		if _, err := e.m.Propose(ctx, req(KindIP, netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}).String())); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.m.Propose(ctx, req(KindIP, "203.0.113.9")); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("limit not enforced: %v", err)
	}
}

func TestPartialFailureLeavesNothingBlocked(t *testing.T) {
	e := newEnv(t)
	a, _ := e.m.Propose(ctx, req(KindIP, "203.0.113.7"))
	e.fail = true
	got, err := e.m.Approve(ctx, a.ID, "owner")
	if err == nil || !strings.Contains(err.Error(), "nothing is blocked") || got.Status != StatusFailed {
		t.Fatalf("approve with failing nft: %+v %v", got, err)
	}
	if act, _ := e.m.DB.Active(); len(act) != 0 {
		t.Fatal("a failed enforcement must not stay active in the database")
	}
	stored, _ := e.m.DB.Get(a.ID)
	if stored.Error == "" || stored.Status != StatusFailed {
		t.Errorf("failure not recorded: %+v", stored)
	}

	// A lift that cannot reach the firewall keeps the action active and says so.
	e.fail = false
	b, _ := e.m.Propose(ctx, req(KindIP, "203.0.113.8"))
	if _, err := e.m.Approve(ctx, b.ID, "owner"); err != nil {
		t.Fatal(err)
	}
	e.fail = true
	err = e.m.Lift(ctx, b.ID, "owner", "test")
	if err == nil || !strings.Contains(err.Error(), "still enforced") {
		t.Fatalf("lift: %v", err)
	}
	if s, _ := e.m.DB.Get(b.ID); s.Status != StatusActive {
		t.Fatalf("status after failed lift = %s, want active", s.Status)
	}
	e.fail = false
	if err := e.m.Lift(ctx, b.ID, "owner", "test"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(e.lastScript(), "203.0.113.8") {
		t.Error("lifted block still in the ruleset")
	}
	if len(strings.TrimSpace(e.lastScript())) == 0 || strings.Contains(e.lastScript(), "table ip netshield_resp {") {
		t.Errorf("with nothing active the table should be removed:\n%s", e.lastScript())
	}
}

func TestExpiry(t *testing.T) {
	e := newEnv(t)
	r := req(KindIP, "203.0.113.7")
	r.TTL = 2 * time.Minute
	a, _ := e.m.Propose(ctx, r)
	e.m.Approve(ctx, a.ID, "owner")
	e.clock = e.clock.Add(time.Minute)
	res, err := e.m.Reconcile(ctx)
	if err != nil || res.Expired != 0 || res.Active != 1 || !strings.Contains(e.lastScript(), "timeout 60s") {
		t.Fatalf("before expiry: %+v %v\n%s", res, err, e.lastScript())
	}
	e.clock = e.clock.Add(61 * time.Second)
	res, err = e.m.Reconcile(ctx)
	if err != nil || res.Expired != 1 || res.Active != 0 {
		t.Fatalf("after expiry: %+v %v", res, err)
	}
	got, _ := e.m.DB.Get(a.ID)
	if got.Status != StatusExpired || got.EndedAt.IsZero() {
		t.Fatalf("%+v", got)
	}
	log, _ := e.m.DB.AuditLog(20, a.ID)
	var events []string
	for _, l := range log {
		events = append(events, l.Event)
	}
	if strings.Join(events, ",") != "expire,approve,propose" {
		t.Errorf("audit trail = %v", events)
	}
	if err := e.m.Lift(ctx, a.ID, "owner", "x"); err == nil {
		t.Error("lifting an expired action must fail")
	}
}

func TestProtectedListChangeEndsExistingBlock(t *testing.T) {
	e := newEnv(t)
	a, _ := e.m.Propose(ctx, req(KindIP, "203.0.113.7"))
	e.m.Approve(ctx, a.ID, "owner")
	b, _ := e.m.Propose(ctx, req(KindQuarantine, "10.99.1.12"))
	e.m.Approve(ctx, b.ID, "owner")

	c := testCfg()
	c.Protected = append(c.Protected, "203.0.113.0/24", "10.99.1.12")
	e.m.Guard, _ = NewGuard(gwConfig(), c)
	res, err := e.m.Reconcile(ctx)
	if err != nil || len(res.Ended) != 2 || res.Active != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	for _, id := range []int64{a.ID, b.ID} {
		if s, _ := e.m.DB.Get(id); s.Status != StatusLifted || !strings.Contains(s.EndReason, "protected") {
			t.Errorf("#%d: %+v", id, s)
		}
	}
}

func TestReconcileFollowsDeviceAddressAndRepairsTable(t *testing.T) {
	e := newEnv(t)
	a, _ := e.m.Propose(ctx, req(KindQuarantine, "10.99.1.12"))
	e.m.Approve(ctx, a.ID, "owner")
	e.neigh = []Neighbor{{"10.99.1.30", "aa:aa:aa:aa:aa:12", "REACHABLE"}}
	res, err := e.m.Reconcile(ctx)
	if err != nil || res.Updated != 1 || !strings.Contains(e.lastScript(), "10.99.1.30 timeout") {
		t.Fatalf("%+v %v\n%s", res, err, e.lastScript())
	}
	// The firewall table lost (for example after a restart): reconcile reloads it.
	before := e.nftCalls()
	if _, err := e.m.Reconcile(ctx); err != nil || e.nftCalls() == before {
		t.Fatalf("reconcile did not reload the table: %v", err)
	}
	// A device that moved onto a protected address is not followed there.
	e.neigh = []Neighbor{{"10.99.1.1", "aa:aa:aa:aa:aa:12", "REACHABLE"}}
	if res, _ := e.m.Reconcile(ctx); res.Updated != 0 {
		t.Error("followed a device onto the gateway's address")
	}
}

type fakeDomains struct {
	deny, removed []int64
	err           error
}

func (f *fakeDomains) Deny(_ time.Time, d, _ string, _ time.Time) (int64, error) {
	if f.err != nil {
		return 0, f.err
	}
	id := int64(40 + len(f.deny))
	f.deny = append(f.deny, id)
	return id, nil
}
func (f *fakeDomains) Remove(_ time.Time, id int64) error {
	f.removed = append(f.removed, id)
	return nil
}

func TestDomainBlocks(t *testing.T) {
	e := newEnv(t)
	d := &fakeDomains{}
	e.m.Domains = d
	a, err := e.m.Propose(ctx, req(KindDomain, "Evil.Example."))
	if err != nil || a.Target != "evil.example" {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := e.m.Propose(ctx, req(KindDomain, "not a domain")); err == nil {
		t.Error("bad domain accepted")
	}
	if len(d.deny) != 0 {
		t.Fatal("a proposal must not create a DNS rule")
	}
	if _, err := e.m.Approve(ctx, a.ID, "owner"); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.m.DB.Get(a.ID); got.DNSRule != 40 || got.Status != StatusActive {
		t.Fatalf("%+v", got)
	}
	if err := e.m.Lift(ctx, a.ID, "owner", "done"); err != nil || len(d.removed) != 1 || d.removed[0] != 40 {
		t.Fatalf("lift: %v removed=%v", err, d.removed)
	}
	// DNS failure: nothing active.
	d.err = errors.New("dns db locked")
	b, _ := e.m.Propose(ctx, req(KindDomain, "evil2.example"))
	if got, err := e.m.Approve(ctx, b.ID, "owner"); err == nil || got.Status != StatusFailed {
		t.Fatalf("%+v %v", got, err)
	}
	// nft failure after the DNS rule was added: the DNS rule is removed again.
	d.err = nil
	d.removed = nil
	c, _ := e.m.Propose(ctx, req(KindDomain, "evil3.example"))
	e.fail = true
	if _, err := e.m.Approve(ctx, c.ID, "owner"); err == nil || len(d.removed) != 1 {
		t.Fatalf("rollback of DNS rule: %v removed=%v", err, d.removed)
	}
}

func TestReleaseAllWorksWithoutDatabase(t *testing.T) {
	fake := &execx.Fake{}
	if err := ReleaseAll(ctx, fake); err != nil {
		t.Fatal(err)
	}
	if len(fake.Calls) != 1 || fake.Calls[0].Stdin != Flush() || strings.Contains(fake.Calls[0].Stdin, "table ip netshield\n") {
		t.Fatalf("%+v", fake.Calls)
	}
	e := newEnv(t)
	a, _ := e.m.Propose(ctx, req(KindIP, "203.0.113.7"))
	e.m.Approve(ctx, a.ID, "owner")
	b, _ := e.m.Propose(ctx, req(KindQuarantine, "10.99.1.12"))
	e.m.Approve(ctx, b.ID, "owner")
	pending, _ := e.m.Propose(ctx, req(KindIP, "203.0.113.8"))
	n, err := e.m.ReleaseAll(ctx, "owner")
	if err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	if act, _ := e.m.DB.Active(); len(act) != 0 {
		t.Error("actions still active")
	}
	if p, _ := e.m.DB.Get(pending.ID); p.Status != StatusPending {
		t.Error("release-all must not approve or reject pending proposals")
	}
	if e.lastScript() != "" && e.lastScript() != Flush() {
		t.Errorf("unexpected final script:\n%s", e.lastScript())
	}
}

func TestRejectAndStates(t *testing.T) {
	e := newEnv(t)
	a, _ := e.m.Propose(ctx, req(KindIP, "203.0.113.7"))
	if err := e.m.Reject(a.ID, "owner", "false positive"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.Approve(ctx, a.ID, "owner"); err == nil {
		t.Error("approved a rejected action")
	}
	if e.nftCalls() != 0 {
		t.Error("rejecting must not touch the firewall")
	}
	if _, err := e.m.DB.Get(999); !errors.Is(err, ErrNotFound) {
		t.Error("missing id")
	}
}

func TestParseNeigh(t *testing.T) {
	got := ParseNeigh(`10.99.1.12 dev nsl-br0 lladdr AA:BB:CC:00:00:12 REACHABLE
10.99.1.13 dev nsl-br0  FAILED
10.99.1.14 dev nsl-br0 lladdr zz STALE
garbage`)
	if len(got) != 1 || got[0].IP != "10.99.1.12" || got[0].MAC != "aa:bb:cc:00:00:12" || got[0].State != "REACHABLE" {
		t.Fatalf("%+v", got)
	}
	moved := []Neighbor{{"10.99.1.12", "aa:aa:aa:aa:aa:12", "STALE"}, {"10.99.1.30", "aa:aa:aa:aa:aa:12", "REACHABLE"}}
	if ip, _ := ipForMAC(moved, "aa:aa:aa:aa:aa:12"); ip != "10.99.1.30" {
		t.Errorf("fresh entry should win, got %s", ip)
	}
}

func TestConfigValidation(t *testing.T) {
	if err := testCfg().Validate(); err != nil {
		t.Fatal(err)
	}
	mut := map[string]func(*Config){
		"version":     func(c *Config) { c.Version = 2 },
		"max ttl":     func(c *Config) { c.MaxTTLSeconds = 10 },
		"default>max": func(c *Config) { c.DefaultTTLSeconds = c.MaxTTLSeconds + 1 },
		"active":      func(c *Config) { c.MaxActive = 0 },
		"prefix":      func(c *Config) { c.MinBlockPrefixLen = 4 },
		"protected":   func(c *Config) { c.Protected = []string{"nope"} },
		"ipv6":        func(c *Config) { c.Protected = []string{"2001:db8::1"} },
	}
	for name, f := range mut {
		c := testCfg()
		f(c)
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestProtectedElemsHaveNoOverlaps(t *testing.T) {
	e := newEnv(t)
	c := testCfg()
	c.Protected = []string{"10.99.1.1", "10.99.1.0/24", "10.99.1.1", "10.99.0.0/16"}
	e.m.Guard, _ = NewGuard(gwConfig(), c)
	got := e.m.protectedElems()
	for i, p := range got {
		for j, q := range got {
			if i != j && netip.MustParsePrefix(p).Overlaps(netip.MustParsePrefix(q)) {
				t.Errorf("overlap %s %s in %v", p, q, got)
			}
		}
	}
	if len(got) != 1 || got[0] != "10.99.0.0/16" {
		t.Errorf("elements = %v, want only 10.99.0.0/16", got)
	}
}

func TestPrivateMACAndMissingMACWarn(t *testing.T) {
	e := newEnv(t)
	e.neigh = append(e.neigh, Neighbor{"10.99.1.40", "da:aa:aa:aa:aa:40", "REACHABLE"}) // 0xda has the local bit
	a, err := e.m.Propose(ctx, req(KindQuarantine, "10.99.1.40"))
	if err != nil || len(a.Warnings) != 1 || !strings.Contains(a.Warnings[0], "randomised") {
		t.Fatalf("%+v %v", a, err)
	}
	e.neigh = append(e.neigh, Neighbor{"10.99.1.41", "a4:aa:aa:aa:aa:41", "REACHABLE"}) // 0xa4: globally unique
	b, err := e.m.Propose(ctx, req(KindQuarantine, "10.99.1.41"))
	if err != nil || len(b.Warnings) != 0 {
		t.Fatalf("a fixed MAC should not warn: %+v %v", b, err)
	}
	e.neigh = nil
	c, err := e.m.Propose(ctx, req(KindQuarantine, "10.99.1.50"))
	if err != nil || len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "no hardware address") {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestAuditRecordsOSUser(t *testing.T) {
	e := newEnv(t)
	e.m.DB.OSUser = "tester(1000)"
	a, _ := e.m.Propose(ctx, Request{Kind: KindIP, Target: "203.0.113.7", Reason: "x", Actor: "somebody-else"})
	log, _ := e.m.DB.AuditLog(5, a.ID)
	if len(log) != 1 || log[0].Actor != "somebody-else" || log[0].OSUser != "tester(1000)" {
		t.Fatalf("%+v", log)
	}
}
