package dnsfilter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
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
		Version: 1, Listen: "10.99.1.1", Upstream: []string{"10.99.100.10"}, HealthName: "example.lab",
		Categories:      map[string]string{"malware": "block", "phishing": "block", "c2": "block", "ads": "observe", "adult": "observe"},
		BlockConfidence: 0.8, RetentionDays: 90,
		Feeds: []Feed{
			{Name: "mal", Category: "malware", Format: "hosts", Path: "/x", Confidence: 0.95, MaxAge: "24h"},
			{Name: "phish", Category: "phishing", Format: "domains", Path: "/y", Confidence: 0.9, MaxAge: "24h"},
			{Name: "ads", Category: "ads", Format: "domains", Path: "/z", Confidence: 0.7, MaxAge: "24h"},
			{Name: "maybe", Category: "c2", Format: "domains", Path: "/w", Confidence: 0.5, MaxAge: "24h"},
		},
		Devices: []Device{
			{IP: "10.99.1.12", Name: "tablet", Allow: []string{"phishing"}},
			{IP: "10.99.1.13", Name: "kids", Block: []string{"ads"}},
		},
	}
}

func feedData() map[string][]string {
	return map[string][]string{
		"mal":   {"bad-malware.lab", "evil.example"},
		"phish": {"phish.lab"},
		"ads":   {"ads.lab"},
		"maybe": {"shady-c2.lab"},
	}
}

func TestConfigValidation(t *testing.T) {
	if err := baseCfg().Validate(gw()); err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*Config){
		"wildcard listen":     func(c *Config) { c.Listen = "0.0.0.0" },
		"wan listen":          func(c *Config) { c.Listen = "10.99.0.2" },
		"no upstream":         func(c *Config) { c.Upstream = nil },
		"bad health":          func(c *Config) { c.HealthName = "nodot" },
		"unknown category":    func(c *Config) { c.Categories["gambling"] = "block" },
		"bad action":          func(c *Config) { c.Categories["ads"] = "nuke" },
		"bad confidence":      func(c *Config) { c.BlockConfidence = 2 },
		"retention":           func(c *Config) { c.RetentionDays = 0 },
		"duplicate feed":      func(c *Config) { c.Feeds[1].Name = "mal" },
		"bad feed format":     func(c *Config) { c.Feeds[0].Format = "xml" },
		"feed both sources":   func(c *Config) { c.Feeds[0].URL = "https://x.test/l" },
		"feed http url":       func(c *Config) { c.Feeds[0].Path = ""; c.Feeds[0].URL = "http://x.test/l" },
		"feed max age":        func(c *Config) { c.Feeds[0].MaxAge = "5m" },
		"device outside lan":  func(c *Config) { c.Devices[0].IP = "192.168.1.5" },
		"duplicate device":    func(c *Config) { c.Devices[1].IP = c.Devices[0].IP },
		"device bad category": func(c *Config) { c.Devices[0].Block = []string{"nope"} },
	}
	for name, mutate := range tests {
		c := baseCfg()
		mutate(c)
		if err := c.Validate(gw()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNormalizeDomain(t *testing.T) {
	for in, want := range map[string]string{"Example.COM.": "example.com", " a.b ": "a.b", "x_y.example.org": "x_y.example.org"} {
		if got, ok := NormalizeDomain(in); !ok || got != want {
			t.Errorf("%q -> %q, %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "localhost", "single", "1.2.3.4", "bad..dot", "-x.example", "a b.example", "x.example/path", strings.Repeat("a", 64) + ".com"} {
		if d, ok := NormalizeDomain(bad); ok {
			t.Errorf("%q accepted as %q", bad, d)
		}
	}
}

func TestParseFeed(t *testing.T) {
	hosts := "# comment\n0.0.0.0 Bad.Example  # trailing\n127.0.0.1 localhost\n0.0.0.0 a.example b.example\nnonsense\n0.0.0.0 bad.example\n"
	d, skipped, err := ParseFeed(strings.NewReader(hosts), "hosts")
	if err != nil || strings.Join(d, ",") != "a.example,b.example,bad.example" || skipped != 2 {
		t.Errorf("hosts: %v skipped=%d err=%v", d, skipped, err)
	}
	d, skipped, _ = ParseFeed(strings.NewReader("x.example\n\n# c\n1.2.3.4\ny.example extra\n"), "domains")
	if strings.Join(d, ",") != "x.example,y.example" || skipped != 1 {
		t.Errorf("domains: %v skipped=%d", d, skipped)
	}
	if _, _, err := ParseFeed(strings.NewReader("x"), "bogus"); err == nil {
		t.Error("unknown format accepted")
	}
}

type memFetch map[string]string

func (m memFetch) fetch(_ context.Context, f Feed) (io.ReadCloser, error) {
	s, ok := m[f.Name]
	if !ok {
		return nil, errors.New("source unavailable")
	}
	return io.NopCloser(strings.NewReader(s)), nil
}

func TestFeedUpdateKeepsOldDataOnFailure(t *testing.T) {
	st := Store{Dir: t.TempDir()}
	f := Feed{Name: "mal", Category: "malware", Format: "domains", Path: "x", Confidence: 0.9, MaxAge: "24h"}
	t0 := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	src := memFetch{"mal": "a.example\nb.example\nc.example\nd.example\n"}
	if err := st.Update(context.Background(), f, src.fetch, t0); err != nil {
		t.Fatal(err)
	}
	meta, _ := st.LoadMeta()
	if m := meta["mal"]; m.Count != 4 || m.SHA256 == "" || !m.LastSuccess.Equal(t0) || m.Source != "file:x" {
		t.Errorf("provenance wrong: %+v", m)
	}
	// unreachable source
	if err := st.Update(context.Background(), f, memFetch{}.fetch, t0.Add(time.Hour)); err == nil {
		t.Fatal("expected fetch error")
	}
	// suspicious shrink
	if err := st.Update(context.Background(), f, memFetch{"mal": "a.example\n"}.fetch, t0.Add(2*time.Hour)); err == nil || !strings.Contains(err.Error(), "shrank") {
		t.Fatalf("shrink not rejected: %v", err)
	}
	// empty feed
	if err := st.Update(context.Background(), f, memFetch{"mal": "# nothing\n"}.fetch, t0.Add(3*time.Hour)); err == nil {
		t.Fatal("empty feed accepted")
	}
	d, _ := st.Domains("mal")
	if len(d) != 4 {
		t.Errorf("old data lost: %v", d)
	}
	meta, _ = st.LoadMeta()
	if !meta["mal"].LastSuccess.Equal(t0) || meta["mal"].LastError == "" {
		t.Errorf("error not recorded against the last success: %+v", meta["mal"])
	}
}

func TestFeedStatusStates(t *testing.T) {
	st := Store{Dir: t.TempDir()}
	c := baseCfg()
	c.Feeds = c.Feeds[:2]
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	byName := func() map[string]string {
		ss, err := st.Status(c, now)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]string{}
		for _, s := range ss {
			m[s.Name] = s.State
		}
		return m
	}
	if got := byName(); got["mal"] != "missing" || got["phish"] != "missing" {
		t.Errorf("never fetched: %v", got)
	}
	src := memFetch{"mal": "0.0.0.0 a.example\n", "phish": "b.example\n"}
	_ = st.Update(context.Background(), c.Feeds[0], src.fetch, now.Add(-time.Hour))
	_ = st.Update(context.Background(), c.Feeds[1], src.fetch, now.Add(-48*time.Hour))
	if got := byName(); got["mal"] != "fresh" || got["phish"] != "stale" {
		t.Errorf("fresh/stale: %v", got)
	}
	_ = st.Update(context.Background(), c.Feeds[0], memFetch{}.fetch, now)
	if got := byName(); got["mal"] != "error" {
		t.Errorf("failed latest update should show error: %v", got)
	}
}

func rule(id int64, kind, domain, dev string) Rule {
	return Rule{ID: id, Kind: kind, Domain: domain, DeviceIP: dev}
}

func TestEngineDecisions(t *testing.T) {
	e := NewEngine(baseCfg(), feedData(), []Rule{
		rule(1, "allow", "sub.bad-malware.lab", ""),
		rule(2, "deny", "tracker.example", ""),
		rule(3, "allow", "ads.lab", "10.99.1.13"),
	})
	tests := []struct {
		client, name, want string
	}{
		{"", "bad-malware.lab", DecisionBlocked},
		{"", "www.bad-malware.lab", DecisionBlocked},   // subdomain of a blocked name
		{"", "sub.bad-malware.lab", DecisionAllowed},   // allow rule beats the feed
		{"", "x.sub.bad-malware.lab", DecisionAllowed}, // and covers its subdomains
		{"", "tracker.example", DecisionBlocked},       // explicit deny
		{"", "phish.lab", DecisionBlocked},
		{"10.99.1.12", "phish.lab", DecisionAllowed},       // device allows the category
		{"10.99.1.12", "bad-malware.lab", DecisionBlocked}, // but not malware
		{"", "ads.lab", DecisionObserved},                  // ads default to observe
		{"10.99.1.13", "ads.lab", DecisionAllowed},         // device allow rule beats device block
		{"10.99.1.14", "ads.lab", DecisionObserved},        // a rule for another device does not apply
		{"", "shady-c2.lab", DecisionObserved},             // low-confidence feed is downgraded
		{"", "fine.example", DecisionNone},
		{"", "not a domain", DecisionNone},
	}
	for _, tc := range tests {
		if got := e.Decide(tc.client, tc.name); got.Action != tc.want {
			t.Errorf("Decide(%q, %q) = %s (%s), want %s", tc.client, tc.name, got.Action, got.Reason, tc.want)
		}
	}
	if d := e.Decide("10.99.1.13", "other-ads.example"); d.Action != DecisionNone {
		t.Errorf("unlisted domain: %v", d)
	}
	e2 := NewEngine(baseCfg(), feedData(), nil)
	if d := e2.Decide("10.99.1.13", "ads.lab"); d.Action != DecisionBlocked || !strings.Contains(d.Reason, "this device") {
		t.Errorf("device block override: %+v", d)
	}
}

func TestSpecificRuleWinsAndAllowBeatsDenyAtTies(t *testing.T) {
	e := NewEngine(baseCfg(), feedData(), []Rule{
		rule(1, "allow", "example.org", ""), rule(2, "deny", "bad.example.org", ""),
		rule(3, "deny", "both.example", ""), rule(4, "allow", "both.example", ""),
	})
	if got := e.Decide("", "x.bad.example.org").Action; got != DecisionBlocked {
		t.Errorf("more specific deny should win, got %s", got)
	}
	if got := e.Decide("", "good.example.org").Action; got != DecisionAllowed {
		t.Errorf("got %s", got)
	}
	if got := e.Decide("", "both.example").Action; got != DecisionAllowed {
		t.Errorf("allow must beat deny at equal specificity, got %s", got)
	}
}

// model of how Unbound applies local zones to one client: the client's view is
// searched first (view-first), then the global zones; the longest matching zone
// wins; a per-client override replaces that zone's type. always_nxdomain
// blocks, everything else resolves normally.
func zoneBlocks(global, view, override map[string]string, name string) bool {
	for _, zones := range []map[string]string{view, global} {
		for _, a := range ancestors(name) {
			if typ, ok := zones[a]; ok {
				if o, ok := override[a]; ok {
					typ = o
				}
				return typ == zoneBlock
			}
		}
	}
	return false
}

func parseOverrides(t *testing.T, text, ip string) map[string]string {
	t.Helper()
	o := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(text), "\n") {
		if l == "" {
			continue
		}
		var name, net, typ string
		if _, err := fmt.Sscanf(l, "local-zone-override: %q %s %s", &name, &net, &typ); err != nil {
			t.Fatalf("bad override line %q: %v", l, err)
		}
		if net == ip+"/32" {
			o[strings.TrimSuffix(name, ".")] = typ
		}
	}
	return o
}

func parseZones(t *testing.T, text string) map[string]string {
	t.Helper()
	z := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(text), "\n") {
		if l == "" {
			continue
		}
		var name, typ string
		if _, err := fmt.Sscanf(l, "local-zone: %q %s", &name, &typ); err != nil {
			t.Fatalf("bad line %q: %v", l, err)
		}
		z[strings.TrimSuffix(name, ".")] = typ
	}
	return z
}

func TestCompiledZonesAgreeWithEngine(t *testing.T) {
	rules := []Rule{rule(1, "allow", "sub.bad-malware.lab", ""), rule(2, "deny", "tracker.example", ""),
		rule(3, "allow", "ads.lab", "10.99.1.13"), rule(4, "deny", "good.lab", "10.99.1.12")}
	cfg := baseCfg()
	e := NewEngine(cfg, feedData(), rules)
	c, err := Compile(cfg, e, feedData(), Options{Dir: "/d", RunDir: "/r", LAN: netip.MustParsePrefix("10.99.1.0/24")})
	if err != nil {
		t.Fatal(err)
	}
	global := parseZones(t, c.Blocklist)
	views := map[string]map[string]string{}
	for ip := range c.Summary.Views {
		if body, ok := c.Views["view-"+viewName(ip)+".conf"]; ok {
			views[ip] = parseZones(t, body)
		}
	}
	names := []string{"bad-malware.lab", "www.bad-malware.lab", "sub.bad-malware.lab", "x.sub.bad-malware.lab", "evil.example", "phish.lab",
		"ads.lab", "shady-c2.lab", "tracker.example", "good.lab", "fine.example", "a.phish.lab", "fake.phish.lab"}
	for _, client := range []string{"", "10.99.1.11", "10.99.1.12", "10.99.1.13"} {
		over := parseOverrides(t, c.Overrides, client)
		for _, n := range names {
			want := e.Decide(client, n).Action == DecisionBlocked
			if got := zoneBlocks(global, views[client], over, n); got != want {
				t.Errorf("client %q name %q: resolver blocks=%v, engine blocks=%v", client, n, got, want)
			}
		}
	}
	if !strings.Contains(c.Overrides, `local-zone-override: "phish.lab." 10.99.1.12/32 always_transparent`) {
		t.Errorf("category allow for a device must become a local-zone-override:\n%s", c.Overrides)
	}
	if strings.Contains(c.Overrides, "10.99.1.11") {
		t.Error("a device without differences must not get overrides")
	}
	for _, ip := range []string{"10-99-1-11", "10-99-1-13"} {
		if _, ok := c.Views["view-dev-"+ip+".conf"]; ok {
			t.Errorf("device %s has no policy difference and must not get a view", ip)
		}
	}
	for _, w := range []string{"access-control-view: 10.99.1.12/32", "view-first: yes", "overrides.conf", "forward-addr: 10.99.100.10", "interface: 10.99.1.1",
		"log-queries: yes", "access-control: 10.99.1.0/24 allow", "do-ip6: no"} {
		if !strings.Contains(c.Conf, w) {
			t.Errorf("config missing %q:\n%s", w, c.Conf)
		}
	}
	if strings.Contains(c.Conf, "0.0.0.0") {
		t.Error("config must not listen on a wildcard address")
	}
	if !strings.Contains(c.Blocklist, `local-zone: "bad-malware.lab." always_nxdomain`) {
		t.Errorf("blocklist missing zone:\n%s", c.Blocklist)
	}
	if strings.Contains(c.Blocklist, "shady-c2") || strings.Contains(c.Blocklist, "ads.lab") {
		t.Error("observe-only and low-confidence domains must not be blocked globally")
	}
}

func openDB(t *testing.T) *DB {
	t.Helper()
	db, err := OpenDB(filepath.Join(t.TempDir(), "dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestRulesExpiryAndAudit(t *testing.T) {
	db := openDB(t)
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	id, err := db.AddRule(now, "deny", "Temp.Example.", "", "testing", now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddRule(now, "allow", "keep.example", "10.99.1.12", "", time.Time{}); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func() error{
		"bad kind":    func() error { _, e := db.AddRule(now, "maybe", "x.example", "", "", time.Time{}); return e },
		"bad domain":  func() error { _, e := db.AddRule(now, "deny", "nodot", "", "", time.Time{}); return e },
		"past expiry": func() error { _, e := db.AddRule(now, "deny", "x.example", "", "", now.Add(-time.Minute)); return e },
		"multiline":   func() error { _, e := db.AddRule(now, "deny", "x.example", "", "a\nb", time.Time{}); return e },
	} {
		if f() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	rules, _ := db.ActiveRules(now)
	if len(rules) != 2 || rules[0].Domain != "temp.example" || rules[0].ExpiresAt.IsZero() {
		t.Fatalf("rules = %+v", rules)
	}
	later := now.Add(2 * time.Hour)
	if r, _ := db.ActiveRules(later); len(r) != 1 {
		t.Errorf("expired rule still active: %+v", r)
	}
	if n, err := db.ExpireRules(later); err != nil || n != 1 {
		t.Fatalf("ExpireRules = %d, %v", n, err)
	}
	if n, _ := db.ExpireRules(later); n != 0 {
		t.Error("expiry must be idempotent")
	}
	if err := db.RemoveRule(later, id); err == nil {
		t.Error("removing an already expired rule should fail")
	}
	log, _ := db.AuditLog(20)
	var actions []string
	for _, e := range log {
		actions = append(actions, e.Action)
	}
	sort.Strings(actions)
	if strings.Join(actions, ",") != "rule-add,rule-add,rule-expired" {
		t.Errorf("audit actions = %v", actions)
	}
}

func TestQueriesRetentionAndFilters(t *testing.T) {
	db := openDB(t)
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	old := now.AddDate(0, 0, -100).Unix()
	_ = db.RecordQueries([]QueryRecord{
		{TS: old, ClientIP: "10.99.1.11", QName: "old.example", QType: "A", Decision: DecisionNone},
		{TS: now.Unix(), ClientIP: "10.99.1.11", QName: "bad.lab", QType: "A", Decision: DecisionBlocked},
		{TS: now.Unix(), ClientIP: "10.99.1.12", QName: "good.lab", QType: "A", Decision: DecisionNone},
	})
	n, err := db.PruneQueries(now, 90)
	if err != nil || n != 1 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	if got, _ := db.ListQueries("", DecisionBlocked, 10); len(got) != 1 || got[0].QName != "bad.lab" {
		t.Errorf("blocked filter: %+v", got)
	}
	if got, _ := db.ListQueries("10.99.1.12", "", 10); len(got) != 1 || got[0].QName != "good.lab" {
		t.Errorf("client filter: %+v", got)
	}
}

func TestFalsePositiveWorkflow(t *testing.T) {
	db := openDB(t)
	now := time.Now()
	id, err := db.ReportFalsePositive(now, "Shop.Example", "10.99.1.12", "order page blocked")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ReportFalsePositive(now, "nodot", "", ""); err == nil {
		t.Error("invalid domain accepted")
	}
	if err := db.ResolveFalsePositive(now, id, "maybe"); err == nil {
		t.Error("bad status accepted")
	}
	if err := db.ResolveFalsePositive(now, id, "allowed"); err != nil {
		t.Fatal(err)
	}
	if err := db.ResolveFalsePositive(now, id, "allowed"); err == nil {
		t.Error("closing twice should fail")
	}
	fps, _ := db.ListFalsePositives()
	if len(fps) != 1 || fps[0].Status != "allowed" || fps[0].Domain != "shop.example" {
		t.Errorf("fps = %+v", fps)
	}
}

func TestParseQueryLineAndIngest(t *testing.T) {
	if ts, c, q, ty, ok := ParseQueryLine("[1764163200] unbound[123:0] info: 10.99.1.11 bad-malware.lab. A IN"); !ok || ts != 1764163200 || c != "10.99.1.11" || q != "bad-malware.lab." || ty != "A" {
		t.Errorf("parse: %v %v %v %v %v", ts, c, q, ty, ok)
	}
	for _, bad := range []string{"", "garbage", "[x] unbound[1:0] info: a b c IN", "[1] unbound[1:0] notice: something"} {
		if _, _, _, _, ok := ParseQueryLine(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
	db := openDB(t)
	cfg := baseCfg()
	e := NewEngine(cfg, feedData(), nil)
	logPath := filepath.Join(t.TempDir(), "query.log")
	now := time.Unix(1764163300, 0)
	write := func(s string) {
		f, _ := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		f.WriteString(s)
		f.Close()
	}
	write("[1764163200] unbound[1:0] info: 10.99.1.11 bad-malware.lab. A IN\n" +
		"[1764163201] unbound[1:0] info: 10.99.1.1 example.lab. A IN\n" + // our own health check
		"[1764163202] unbound[1:0] info: 10.99.1.13 ads.lab. A IN\n" +
		"[1764163203] unbound[1:0] info: 10.99.1.12 good.lab. AAAA IN\n" +
		"[1764163204] unbound[1:0] info: 10.99.1.12 half-writ") // incomplete line
	n, err := Ingest(db, cfg, e, logPath, now)
	if err != nil || n != 3 {
		t.Fatalf("ingest = %d, %v", n, err)
	}
	write("ten line\n[1764163205] unbound[1:0] info: 10.99.1.11 phish.lab. A IN\n")
	if n, err := Ingest(db, cfg, e, logPath, now); err != nil || n != 1 {
		t.Fatalf("second ingest = %d, %v (each line must be stored once; the partial line is garbage)", n, err)
	}
	if n, _ := Ingest(db, cfg, e, logPath, now); n != 0 {
		t.Errorf("re-ingest stored %d duplicates", n)
	}
	got, _ := db.ListQueries("10.99.1.13", "", 10)
	if len(got) != 1 || got[0].Decision != DecisionBlocked || got[0].DeviceName != "kids" || got[0].QName != "ads.lab" {
		t.Errorf("kids query: %+v", got)
	}
	if b, _ := db.ListQueries("", DecisionBlocked, 10); len(b) != 3 {
		t.Errorf("blocked decisions = %+v", b)
	}
	// truncated log: offset resets
	if err := os.WriteFile(logPath, []byte("[1764163300] unbound[1:0] info: 10.99.1.11 new.example. A IN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, _ := Ingest(db, cfg, e, logPath, now); n != 1 {
		t.Errorf("truncated log: stored %d", n)
	}
	if n, err := Ingest(db, cfg, e, filepath.Join(t.TempDir(), "absent.log"), now); err != nil || n != 0 {
		t.Errorf("missing log: %d, %v", n, err)
	}
}

// --- manager ---

type resolverSim struct {
	t       *testing.T
	m       *Manager
	failOn  string // config path substring that makes startup unhealthy
	started []string
}

func (s *resolverSim) handler(c execx.Call) (string, error) {
	switch {
	case strings.HasSuffix(c.Name, "checkconf"):
		if strings.Contains(c.Args[0], "invalid") {
			return "", errors.New("syntax error")
		}
	case strings.HasSuffix(c.Name, "unbound"):
		conf := c.Args[1]
		s.started = append(s.started, conf)
		if err := os.MkdirAll(s.m.runDir(), 0o700); err != nil {
			return "", err
		}
		// a running resolver is represented by this test process
		return "", os.WriteFile(s.m.pidPath(), []byte(fmt.Sprint(os.Getpid())), 0o600)
	}
	return "", nil
}

func newManager(t *testing.T) (*Manager, *resolverSim) {
	m := &Manager{Dir: t.TempDir(), Binary: "unbound", Checkconf: "unbound-checkconf", LAN: netip.MustParsePrefix("10.99.1.0/24")}
	sim := &resolverSim{t: t, m: m}
	m.Run = &execx.Fake{Handler: sim.handler}
	m.Signal = func(_ int, sig syscall.Signal) error {
		if sig == syscall.SIGTERM {
			return os.Remove(m.pidPath()) // the simulated resolver exits
		}
		return nil
	}
	m.HealthCheck = func(_ context.Context, _ *Config) error {
		if len(sim.started) > 0 && sim.failOn != "" && strings.Contains(sim.started[len(sim.started)-1], sim.failOn) {
			return errors.New("lookup failed")
		}
		return nil
	}
	return m, sim
}

func writeFeeds(t *testing.T, m *Manager) {
	t.Helper()
	st := m.FeedStore()
	src := memFetch{"mal": "0.0.0.0 bad-malware.lab\n0.0.0.0 evil.example\n", "phish": "phish.lab\n", "ads": "ads.lab\n", "maybe": "shady-c2.lab\n"}
	for _, f := range baseCfg().Feeds {
		if err := st.Update(context.Background(), f, src.fetch, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestApplyCreatesVersionsAndRollsBackOnFailure(t *testing.T) {
	m, sim := newManager(t)
	writeFeeds(t, m)
	db := openDB(t)
	cfg := baseCfg()
	now := time.Now()

	if err := m.Apply(context.Background(), cfg, db, now); err != nil {
		t.Fatal(err)
	}
	if st := m.loadState(); st.Current != 1 {
		t.Fatalf("state after first apply = %+v", st)
	}
	conf, _ := os.ReadFile(filepath.Join(m.versionDir(1), "unbound.conf"))
	if !strings.Contains(string(conf), "interface: 10.99.1.1") {
		t.Errorf("config not written:\n%s", conf)
	}
	for _, f := range []string{"unbound.conf", "blocklist.conf", "overrides.conf", "view-dev-10-99-1-13.conf"} {
		if fi, err := os.Stat(filepath.Join(m.versionDir(1), f)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, fi, err)
		}
	}

	sim.failOn = "v2"
	if err := m.Apply(context.Background(), cfg, db, now); err == nil || !strings.Contains(err.Error(), "previous configuration restored") {
		t.Fatalf("failed apply must restore the previous version, got %v", err)
	}
	if st := m.loadState(); st.Current != 1 {
		t.Errorf("state changed by a failed apply: %+v", st)
	}
	if _, err := os.Stat(m.versionDir(2)); !os.IsNotExist(err) {
		t.Error("failed version directory should be removed")
	}
	if last := sim.started[len(sim.started)-1]; !strings.Contains(last, "v1") {
		t.Errorf("resolver should be running v1 again, last started %s", last)
	}

	sim.failOn = ""
	if err := m.Apply(context.Background(), cfg, db, now); err != nil {
		t.Fatal(err)
	}
	if st := m.loadState(); st.Current != 2 || st.Previous != 1 {
		t.Errorf("state = %+v, want current 2 previous 1 (a failed version number is reused)", st)
	}
}

func TestApplyRejectsInvalidConfigWithoutTouchingTheResolver(t *testing.T) {
	m, sim := newManager(t)
	m.Checkconf = "unbound-checkconf-invalid"
	m.Run = &execx.Fake{Handler: func(c execx.Call) (string, error) {
		if strings.Contains(c.Name, "invalid") {
			return "", errors.New("syntax error")
		}
		return sim.handler(c)
	}}
	writeFeeds(t, m)
	err := m.Apply(context.Background(), baseCfg(), openDB(t), time.Now())
	if err == nil || !strings.Contains(err.Error(), "nothing changed") {
		t.Fatalf("got %v", err)
	}
	if len(sim.started) != 0 {
		t.Error("resolver must not be started with an invalid configuration")
	}
	if _, statErr := os.Stat(m.versionDir(1)); !os.IsNotExist(statErr) {
		t.Error("invalid version must be removed")
	}
}

func TestPlanWritesNothing(t *testing.T) {
	m, _ := newManager(t)
	writeFeeds(t, m)
	c, err := m.Plan(baseCfg(), openDB(t), time.Now())
	if err != nil || c.Summary.GlobalBlocked != 3 { // bad-malware.lab, evil.example, phish.lab
		t.Fatalf("plan = %+v, %v", c, err)
	}
	if _, err := os.Stat(filepath.Join(m.Dir, "versions")); !os.IsNotExist(err) {
		t.Error("Plan must not write version files")
	}
}

func TestStatusCountsStaleFeeds(t *testing.T) {
	m, _ := newManager(t)
	cfg := baseCfg()
	s, err := m.Status(context.Background(), cfg, time.Now())
	if err != nil || s.Running || s.Stale != len(cfg.Feeds) {
		t.Fatalf("status = %+v, %v", s, err)
	}
	writeFeeds(t, m)
	s, _ = m.Status(context.Background(), cfg, time.Now())
	if s.Stale != 0 {
		t.Errorf("fresh feeds reported stale: %+v", s)
	}
}
