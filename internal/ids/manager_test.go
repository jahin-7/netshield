package ids

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jahin-7/netshield/internal/config"
	"github.com/jahin-7/netshield/internal/execx"
)

func gw() *config.Config {
	return &config.Config{Version: 1, NAT: true, IPv6: "block", Interfaces: []config.Interface{
		{Name: "nsl-gw-wan", Role: config.RoleWAN, Address: "10.99.0.2/30", Gateway: "10.99.0.1"},
		{Name: "nsl-br0", Role: config.RoleLAN, Address: "10.99.1.1/24",
			DHCP: &config.DHCP{RangeStart: "10.99.1.100", RangeEnd: "10.99.1.199", Lease: "1h"}},
	}}
}

func baseCfg() *Config {
	return &Config{
		Version: 1, Interface: "nsl-br0",
		RuleSources: []RuleSource{{Name: "local", Path: "/x.rules", MaxAge: "168h"}},
		Devices:     []DeviceName{{IP: "10.99.1.11", Name: "lan1"}},
		Memory:      Memory{FlowMB: 32, StreamMB: 64, ReassemblyMB: 64, DefragMB: 32, HostMB: 16, MaxPending: 512},
		QueueSize:   4096, BatchSize: 200, DedupWindowSec: 60, RetentionDays: 90,
	}
}

func TestConfigValidation(t *testing.T) {
	if err := baseCfg().Validate(gw()); err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*Config){
		"wan interface":    func(c *Config) { c.Interface = "nsl-gw-wan" },
		"physical iface":   func(c *Config) { c.Interface = "wlp1s0" },
		"no sources":       func(c *Config) { c.RuleSources = nil },
		"duplicate source": func(c *Config) { c.RuleSources = append(c.RuleSources, c.RuleSources[0]) },
		"both path+url":    func(c *Config) { c.RuleSources[0].URL = "https://x.test/r" },
		"http url":         func(c *Config) { c.RuleSources[0].Path = ""; c.RuleSources[0].URL = "http://x.test/r" },
		"short max age":    func(c *Config) { c.RuleSources[0].MaxAge = "1m" },
		"device outside":   func(c *Config) { c.Devices[0].IP = "192.168.0.5" },
		"tiny flow memory": func(c *Config) { c.Memory.FlowMB = 1 },
		"batch > queue":    func(c *Config) { c.BatchSize = c.QueueSize + 1 },
		"dedup too long":   func(c *Config) { c.DedupWindowSec = 99999 },
		"retention":        func(c *Config) { c.RetentionDays = 0 },
		"version":          func(c *Config) { c.Version = 2 },
	}
	for name, mutate := range tests {
		c := baseCfg()
		mutate(c)
		if err := c.Validate(gw()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestRenderYAMLIsPassive(t *testing.T) {
	y := RenderYAML(baseCfg(), netip.MustParsePrefix("10.99.1.0/24"), "/logs", "/rules", []string{"local.rules"})
	for _, want := range []string{`HOME_NET: "[10.99.1.0/24]"`, "interface: nsl-br0", "host-mode: sniffer-only", "- local.rules",
		"memcap: 32mb", "payload: no", "packet: no", "community-id: yes", "max-pending-packets: 512", "interval: 5"} {
		if !strings.Contains(y, want) {
			t.Errorf("config missing %q", want)
		}
	}
	for _, forbidden := range []string{"copy-mode", "nfq", "NFQ", "ips", "inline", "payload: yes", "packet: yes"} {
		if strings.Contains(y, forbidden) {
			t.Errorf("passive config must not contain %q", forbidden)
		}
	}
}

func TestCountRules(t *testing.T) {
	data := []byte("# comment\n\nalert http any any -> any any (sid:1;)\n  alert dns any any -> any any (sid:2;)\n#alert tcp any any -> any any (sid:3;)\ndrop tcp any any -> any any (sid:4;)\nreject tcp any any -> any any (sid:5;)\nnonsense\n")
	if total, non := CountRules(data); total != 4 || non != 2 {
		t.Errorf("total=%d nonAlert=%d, want 4 and 2", total, non)
	}
}

type memFetch map[string]string

func (m memFetch) fetch(_ context.Context, s RuleSource) (io.ReadCloser, error) {
	v, ok := m[s.Name]
	if !ok {
		return nil, errors.New("source unavailable")
	}
	return io.NopCloser(strings.NewReader(v)), nil
}

func rulesText(n int) string {
	var sb strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, "alert tcp any any -> any any (msg:\"r%d\"; sid:%d; rev:1;)\n", i, 9100000+i)
	}
	return sb.String()
}

func TestRuleUpdateValidationAndStatus(t *testing.T) {
	st := RuleStore{Dir: t.TempDir()}
	src := RuleSource{Name: "local", Path: "x", MaxAge: "24h"}
	cfg := &Config{RuleSources: []RuleSource{src}}
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	okValidate := func(context.Context, string) error { return nil }
	ctx := context.Background()

	if rs, _ := st.Status(cfg, now); rs[0].State != "missing" {
		t.Errorf("before any update: %+v", rs)
	}
	if err := st.Update(ctx, src, memFetch{"local": rulesText(10)}.fetch, okValidate, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	meta, _ := st.LoadMeta()
	if m := meta["local"]; m.Count != 10 || m.SHA256 == "" || m.Source != "file:x" {
		t.Errorf("provenance: %+v", m)
	}
	if rs, _ := st.Status(cfg, now); rs[0].State != "fresh" || rs[0].Count != 10 {
		t.Errorf("after update: %+v", rs)
	}
	good, _ := os.ReadFile(st.RulePath("local"))

	failing := func(context.Context, string) error { return errors.New("Loading signatures failed") }
	for name, tc := range map[string]struct {
		fetch    Fetcher
		validate func(context.Context, string) error
		want     string
	}{
		"engine rejects": {memFetch{"local": rulesText(10) + "alert broken\n"}.fetch, failing, "engine rejected"},
		"unreachable":    {memFetch{}.fetch, okValidate, "fetch"},
		"empty":          {memFetch{"local": "# nothing\n"}.fetch, okValidate, "no rules"},
		"shrank":         {memFetch{"local": rulesText(3)}.fetch, okValidate, "suspect"},
	} {
		err := st.Update(ctx, src, tc.fetch, tc.validate, now)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want error containing %q", name, err, tc.want)
		}
		if now2, _ := os.ReadFile(st.RulePath("local")); string(now2) != string(good) {
			t.Fatalf("%s replaced the validated rules", name)
		}
	}
	if _, err := os.Stat(st.RulePath("local") + ".candidate"); !os.IsNotExist(err) {
		t.Error("candidate file must be cleaned up")
	}
	if rs, _ := st.Status(cfg, now); rs[0].State != "error" || !strings.Contains(rs[0].Detail, "older rules") {
		t.Errorf("failed update must show error with old rules in use: %+v", rs)
	}
	if rs, _ := st.Status(cfg, now.Add(72*time.Hour)); rs[0].State != "stale" {
		t.Errorf("old rules must be stale: %+v", rs)
	}
	_ = st.Update(ctx, src, memFetch{"local": rulesText(10) + "drop tcp any any -> any any (sid:9;)\n"}.fetch, okValidate, now.Add(time.Hour))
	if rs, _ := st.Status(cfg, now.Add(2*time.Hour)); !strings.Contains(rs[0].Detail, "only alert in passive mode") {
		t.Errorf("drop rules must be called out: %+v", rs)
	}
}

// --- manager with a simulated engine ---

type sim struct {
	t        *testing.T
	m        *Manager
	started  []string
	failWhen string
}

func (s *sim) handler(c execx.Call) (string, error) {
	args := strings.Join(c.Args, " ")
	switch {
	case len(c.Args) > 0 && c.Args[0] == "-V":
		return "This is Suricata version 8.0.3 RELEASE\n", nil
	case len(c.Args) > 0 && c.Args[0] == "-T":
		conf := c.Args[2]
		body, _ := os.ReadFile(conf)
		for _, l := range strings.Split(string(body), "\n") {
			if strings.HasPrefix(l, "default-rule-path:") {
				dir := strings.Trim(strings.TrimSpace(strings.TrimPrefix(l, "default-rule-path:")), `"`)
				files, _ := os.ReadDir(dir)
				for _, f := range files {
					if data, _ := os.ReadFile(filepath.Join(dir, f.Name())); strings.Contains(string(data), "BROKEN") {
						return "", errors.New("Loading signatures failed")
					}
				}
			}
		}
	case len(c.Args) > 0 && c.Args[0] == "-c" && strings.Contains(args, "-D"):
		s.started = append(s.started, c.Args[1])
		return "", os.WriteFile(s.m.pidPath(), []byte(fmt.Sprint(os.Getpid())), 0o600)
	}
	return "", nil
}

func newManager(t *testing.T) (*Manager, *sim) {
	m := &Manager{Dir: t.TempDir(), Binary: "suricata", LAN: netip.MustParsePrefix("10.99.1.0/24")}
	s := &sim{t: t, m: m}
	m.Run = &execx.Fake{Handler: s.handler}
	m.Signal = func(_ int, sig syscall.Signal) error {
		if sig == syscall.SIGTERM {
			return os.Remove(m.pidPath())
		}
		return nil
	}
	m.HealthCheck = func(_ context.Context, _ *Config) error {
		if s.failWhen != "" && len(s.started) > 0 && strings.Contains(s.started[len(s.started)-1], s.failWhen) {
			return errors.New("no statistics")
		}
		return nil
	}
	return m, s
}

func seedRules(t *testing.T, m *Manager, text string) {
	t.Helper()
	if err := writeAtomic(m.Rules().RulePath("local"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func testDB(t *testing.T) *DB {
	db, err := OpenDB(filepath.Join(t.TempDir(), "ids.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestApplyVersionsAndRollbackOnFailure(t *testing.T) {
	m, s := newManager(t)
	seedRules(t, m, rulesText(5))
	db, cfg := testDB(t), baseCfg()
	if err := m.Apply(context.Background(), cfg, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	if st := m.loadState(); st.Current != 1 || st.Engine != "This is Suricata version 8.0.3 RELEASE" {
		t.Fatalf("state = %+v", st)
	}
	args := s.started[0]
	if !strings.HasSuffix(args, "suricata.yaml") {
		t.Errorf("started with %q", args)
	}
	for _, f := range []string{"suricata.yaml", "rules/local.rules"} {
		if fi, err := os.Stat(filepath.Join(m.versionDir(1), f)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, fi, err)
		}
	}
	s.failWhen = "v2"
	err := m.Apply(context.Background(), cfg, db, time.Now())
	if err == nil || !strings.Contains(err.Error(), "previous configuration restored") {
		t.Fatalf("got %v", err)
	}
	if st := m.loadState(); st.Current != 1 {
		t.Errorf("state changed by a failed apply: %+v", st)
	}
	if _, err := os.Stat(m.versionDir(2)); !os.IsNotExist(err) {
		t.Error("failed version must be removed")
	}
	s.failWhen = ""
	if err := m.Apply(context.Background(), cfg, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	if st := m.loadState(); st.Current != 2 || st.Previous != 1 {
		t.Errorf("state = %+v", st)
	}
	if err := m.Rollback(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if st := m.loadState(); st.Current != 1 {
		t.Errorf("after rollback: %+v", st)
	}
	if log, _ := db.AuditLog(10); len(log) != 2 {
		t.Errorf("audit entries = %d, want 2 applies", len(log))
	}
}

func TestApplyWithBrokenRulesChangesNothing(t *testing.T) {
	m, s := newManager(t)
	seedRules(t, m, rulesText(3)+"BROKEN rule\n")
	err := m.Apply(context.Background(), baseCfg(), testDB(t), time.Now())
	if err == nil || !strings.Contains(err.Error(), "nothing changed") {
		t.Fatalf("got %v", err)
	}
	if len(s.started) != 0 {
		t.Error("the sensor must not start with invalid rules")
	}
	if _, err := os.Stat(m.versionDir(1)); !os.IsNotExist(err) {
		t.Error("invalid version must be removed")
	}
}

func TestApplyNeedsValidatedRules(t *testing.T) {
	m, _ := newManager(t)
	err := m.Apply(context.Background(), baseCfg(), testDB(t), time.Now())
	if err == nil || !strings.Contains(err.Error(), "ids rules update") {
		t.Fatalf("got %v", err)
	}
}

func TestPlanIsReadOnly(t *testing.T) {
	m, s := newManager(t)
	seedRules(t, m, rulesText(5))
	out, err := m.Plan(baseCfg())
	if err != nil || !strings.Contains(out, "passive IDS") || !strings.Contains(out, "rules: local (0 rules)") && !strings.Contains(out, "rules: local") {
		t.Fatalf("plan = %q, %v", out, err)
	}
	if len(s.started) != 0 {
		t.Error("Plan must not start anything")
	}
	if _, err := os.Stat(filepath.Join(m.Dir, "versions")); !os.IsNotExist(err) {
		t.Error("Plan must not write versions")
	}
}

func TestLastStatsAndHealthParsing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "eve.json")
	old := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	write(t, path, statsLine(old, 1, 0)+"\n", "garbage\n")
	fi, _ := os.Stat(path)
	write(t, path, statsLine(old.Add(time.Hour), 99, 3)+"\n")
	if st := lastStats(path, 0, old.Add(30*time.Minute)); st == nil || st.KernelPackets != 99 || st.KernelDrops != 3 {
		t.Errorf("by time: %+v", st)
	}
	if st := lastStats(path, 0, old.Add(2*time.Hour)); st != nil {
		t.Errorf("stats older than the cut-off must be ignored: %+v", st)
	}
	if st := lastStats(path, fi.Size(), time.Time{}); st == nil || st.KernelPackets != 99 {
		t.Errorf("by offset: %+v", st)
	}
	end, _ := os.Stat(path)
	if st := lastStats(path, end.Size(), time.Time{}); st != nil {
		t.Errorf("nothing was written after the offset: %+v", st)
	}
	if st := lastStats(path, end.Size()+500, time.Time{}); st == nil {
		t.Error("an offset past the end means the log was rotated: read from the start")
	}
	if lastStats(filepath.Join(dir, "absent"), 0, old) != nil {
		t.Error("missing log")
	}
}

func TestRealHealthIgnoresStatsFromBeforeTheStartAndChecksRuleCount(t *testing.T) {
	m, _ := newManager(t)
	m.HealthCheck = nil
	m.HealthTimeout = 600 * time.Millisecond
	for _, d := range []string{m.runDir(), m.logDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(m.pidPath(), []byte(fmt.Sprint(os.Getpid())), 0o600)
	now := time.Now()
	// statistics from the previous process, written just before the restart
	write(t, m.EveLog(), statsLine(now.Add(-time.Second), 10, 0)+"\n")
	fi, _ := os.Stat(m.EveLog())
	m.startOffset, m.expectRules = fi.Size(), 4
	if err := m.Health(context.Background(), baseCfg()); err == nil || !strings.Contains(err.Error(), "no statistics") {
		t.Errorf("stale statistics must not count as healthy: %v", err)
	}
	write(t, m.EveLog(), statsLine(now, 10, 0)+"\n")
	if err := m.Health(context.Background(), baseCfg()); err != nil {
		t.Errorf("healthy sensor: %v", err)
	}
	m.expectRules = 5
	if err := m.Health(context.Background(), baseCfg()); err == nil || !strings.Contains(err.Error(), "loaded 4 rules but 5") {
		t.Errorf("rule count mismatch must be unhealthy: %v", err)
	}
	bad := `{"timestamp":"` + now.Add(time.Second).Format("2006-01-02T15:04:05.000000-0700") + `","event_type":"stats","stats":{"capture":{"kernel_packets":1},"detect":{"engines":[{"rules_loaded":3,"rules_failed":2}]}}}` + "\n"
	write(t, m.EveLog(), bad)
	m.expectRules = 0
	if err := m.Health(context.Background(), baseCfg()); err == nil || !strings.Contains(err.Error(), "failed") {
		t.Errorf("failed rules must be unhealthy: %v", err)
	}
}
