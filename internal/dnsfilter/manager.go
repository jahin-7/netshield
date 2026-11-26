package dnsfilter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jahin-7/netshield/internal/diag"
	"github.com/jahin-7/netshield/internal/execx"
)

const keepVersions = 3

// Manager generates, validates, starts and rolls back the resolver
// configuration. Each apply writes a new numbered version directory; the
// previous one is kept for rollback.
type Manager struct {
	Run       execx.Runner
	Dir       string // state directory for DNS data
	Binary    string // unbound executable
	Checkconf string // unbound-checkconf executable
	RunAs     string // empty keeps the invoking user (lab)
	LAN       netip.Prefix
	// HealthCheck replaces the real DNS lookup and Signal replaces
	// syscall.Kill (tests only).
	HealthCheck func(ctx context.Context, cfg *Config) error
	Signal      func(pid int, sig syscall.Signal) error
}

func (m *Manager) signal(pid int, sig syscall.Signal) error {
	if m.Signal != nil {
		return m.Signal(pid, sig)
	}
	return syscall.Kill(pid, sig)
}

type versionState struct {
	Current  int `json:"current"`
	Previous int `json:"previous"`
}

func (m *Manager) runDir() string { return filepath.Join(m.Dir, "run") }
func (m *Manager) versionDir(n int) string {
	return filepath.Join(m.Dir, "versions", "v"+strconv.Itoa(n))
}
func (m *Manager) statePath() string { return filepath.Join(m.Dir, "state.json") }
func (m *Manager) pidPath() string   { return filepath.Join(m.runDir(), "unbound.pid") }

// QueryLog is the file Unbound writes queries to.
func (m *Manager) QueryLog() string { return filepath.Join(m.runDir(), "query.log") }

// FeedStore returns the feed store under the DNS directory.
func (m *Manager) FeedStore() Store { return Store{Dir: m.Dir} }

func (m *Manager) loadState() versionState {
	var s versionState
	if data, err := os.ReadFile(m.statePath()); err == nil {
		_ = json.Unmarshal(data, &s)
	}
	return s
}

func (m *Manager) saveState(s versionState) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writeAtomic(m.statePath(), data, 0o600)
}

func (m *Manager) nextVersion() int {
	entries, _ := os.ReadDir(filepath.Join(m.Dir, "versions"))
	max := 0
	for _, e := range entries {
		if n, err := strconv.Atoi(strings.TrimPrefix(e.Name(), "v")); err == nil && n > max {
			max = n
		}
	}
	return max + 1
}

// BuildEngine loads stored feed data and active rules into an engine. Expired
// rules are retired (and audited) first.
func (m *Manager) BuildEngine(cfg *Config, db *DB, now time.Time) (*Engine, map[string][]string, error) {
	if _, err := db.ExpireRules(now); err != nil {
		return nil, nil, err
	}
	rules, err := db.ActiveRules(now)
	if err != nil {
		return nil, nil, err
	}
	feeds := map[string][]string{}
	for _, f := range cfg.Feeds {
		d, err := m.FeedStore().Domains(f.Name)
		if err != nil {
			return nil, nil, err
		}
		feeds[f.Name] = d
	}
	return NewEngine(cfg, feeds, rules), feeds, nil
}

// Plan compiles the policy in memory and summarises it. Nothing is written.
func (m *Manager) Plan(cfg *Config, db *DB, now time.Time) (*Compiled, error) {
	e, feeds, err := m.BuildEngine(cfg, db, now)
	if err != nil {
		return nil, err
	}
	return Compile(cfg, e, feeds, Options{Dir: m.versionDir(m.nextVersion()), RunDir: m.runDir(), LAN: m.LAN, RunAs: m.RunAs})
}

func (m *Manager) writeVersion(n int, c *Compiled) (string, error) {
	dir := m.versionDir(n)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.MkdirAll(m.runDir(), 0o700); err != nil {
		return "", err
	}
	files := map[string]string{"unbound.conf": c.Conf, "blocklist.conf": c.Blocklist, "overrides.conf": c.Overrides}
	for name, body := range c.Views {
		files[name] = body
	}
	for name, body := range files {
		if err := writeAtomic(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			return "", err
		}
	}
	return filepath.Join(dir, "unbound.conf"), nil
}

// Apply writes a new version, validates it, restarts the resolver on it and
// health-checks the result. If anything fails after the old resolver was
// stopped, the previous version is started again.
func (m *Manager) Apply(ctx context.Context, cfg *Config, db *DB, now time.Time) error {
	e, feeds, err := m.BuildEngine(cfg, db, now)
	if err != nil {
		return err
	}
	n := m.nextVersion()
	c, err := Compile(cfg, e, feeds, Options{Dir: m.versionDir(n), RunDir: m.runDir(), LAN: m.LAN, RunAs: m.RunAs})
	if err != nil {
		return err
	}
	conf, err := m.writeVersion(n, c)
	if err != nil {
		return err
	}
	if _, err := m.Run.Run(ctx, "", m.Checkconf, conf); err != nil {
		_ = os.RemoveAll(m.versionDir(n))
		return fmt.Errorf("generated configuration is invalid, nothing changed: %w", err)
	}

	st := m.loadState()
	if err := m.Stop(); err != nil {
		return err
	}
	startErr := m.start(ctx, conf)
	if startErr == nil {
		startErr = m.Health(ctx, cfg)
	}
	if startErr != nil {
		_ = m.Stop()
		msg := fmt.Sprintf("new configuration failed: %v", startErr)
		if st.Current > 0 {
			prev := filepath.Join(m.versionDir(st.Current), "unbound.conf")
			if err := m.start(ctx, prev); err == nil && m.Health(ctx, cfg) == nil {
				msg += "; previous configuration restored"
			} else {
				msg += "; previous configuration could not be restored"
			}
		}
		_ = os.RemoveAll(m.versionDir(n))
		return errors.New(msg)
	}
	if err := m.saveState(versionState{Current: n, Previous: st.Current}); err != nil {
		return err
	}
	_ = db.Audit(now, "dns-apply", map[string]any{"version": n, "blocked": c.Summary.GlobalBlocked, "views": c.Summary.Views})
	m.prune(n)
	return nil
}

// Rollback starts the previous version.
func (m *Manager) Rollback(ctx context.Context, cfg *Config) error {
	st := m.loadState()
	if st.Previous == 0 {
		return errors.New("no previous configuration to roll back to")
	}
	if err := m.Stop(); err != nil {
		return err
	}
	if err := m.start(ctx, filepath.Join(m.versionDir(st.Previous), "unbound.conf")); err != nil {
		return err
	}
	if err := m.Health(ctx, cfg); err != nil {
		return fmt.Errorf("previous configuration failed its health check: %w", err)
	}
	return m.saveState(versionState{Current: st.Previous})
}

func (m *Manager) start(ctx context.Context, conf string) error {
	if _, err := m.Run.Run(ctx, "", m.Binary, "-c", conf); err != nil {
		return err
	}
	for i := 0; i < 30; i++ {
		if _, ok := m.running(); ok {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("resolver did not start")
}

// Stop terminates the resolver if it is running.
func (m *Manager) Stop() error {
	pid, ok := m.running()
	if !ok {
		return nil
	}
	if err := m.signal(pid, syscall.SIGTERM); err != nil {
		return err
	}
	for i := 0; i < 50; i++ {
		if _, ok := m.running(); !ok {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("resolver did not stop")
}

func (m *Manager) running() (int, bool) {
	data, err := os.ReadFile(m.pidPath())
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 || m.signal(pid, 0) != nil {
		return 0, false
	}
	return pid, true
}

// Health resolves the configured health name through the running resolver.
func (m *Manager) Health(ctx context.Context, cfg *Config) error {
	if _, ok := m.running(); !ok {
		return errors.New("resolver is not running")
	}
	if m.HealthCheck != nil {
		return m.HealthCheck(ctx, cfg)
	}
	var last diag.Probe
	for i := 0; i < 3; i++ {
		last = (&diag.Prober{}).DNS(ctx, "health", cfg.Listen, cfg.HealthName, true, 2*time.Second)
		if last.OK {
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return fmt.Errorf("health lookup of %s failed: %s", cfg.HealthName, last.Error)
}

func (m *Manager) prune(current int) {
	entries, _ := os.ReadDir(filepath.Join(m.Dir, "versions"))
	var nums []int
	for _, e := range entries {
		if n, err := strconv.Atoi(strings.TrimPrefix(e.Name(), "v")); err == nil {
			nums = append(nums, n)
		}
	}
	sort.Ints(nums)
	for len(nums) > keepVersions {
		if nums[0] != current {
			_ = os.RemoveAll(m.versionDir(nums[0]))
		}
		nums = nums[1:]
	}
}

// Status describes the resolver and its feeds.
type Status struct {
	Running bool         `json:"running"`
	Healthy bool         `json:"healthy"`
	Version int          `json:"version"`
	Feeds   []FeedStatus `json:"-"`
	Stale   int          `json:"stale_feeds"`
	Error   string       `json:"error,omitempty"`
}

// Status reports the resolver and feed health.
func (m *Manager) Status(ctx context.Context, cfg *Config, now time.Time) (*Status, error) {
	s := &Status{Version: m.loadState().Current}
	_, s.Running = m.running()
	if s.Running {
		if err := m.Health(ctx, cfg); err != nil {
			s.Error = err.Error()
		} else {
			s.Healthy = true
		}
	}
	fs, err := m.FeedStore().Status(cfg, now)
	if err != nil {
		return nil, err
	}
	s.Feeds = fs
	for _, f := range fs {
		if f.State != "fresh" {
			s.Stale++
		}
	}
	return s, nil
}
