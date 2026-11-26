package diag

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jahin-7/netshield/internal/execx"
)

func snap(t time.Time, ids ...string) *Snapshot {
	s := &Snapshot{Time: t, Probes: []Probe{ext("1", false)}, Host: healthyHost()}
	for _, id := range ids {
		s.Diagnoses = append(s.Diagnoses, Diagnosis{ID: id, Title: id, Confidence: Possible, Evidence: []string{"e"}, NextTest: "n"})
	}
	return s
}

func TestSaveRecentAndPersisted(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	for i, ids := range [][]string{{"D-OK"}, {"D-WAN"}, {"D-WAN"}, {"D-WAN"}} {
		p, err := Save(dir, snap(base.Add(time.Duration(i)*time.Minute), ids...))
		if err != nil {
			t.Fatal(err)
		}
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
			t.Errorf("snapshot mode %v, want 0600", fi.Mode().Perm())
		}
	}
	recent, err := Recent(dir, 10)
	if err != nil || len(recent) != 4 {
		t.Fatalf("recent = %d, %v", len(recent), err)
	}
	if !recent[0].Time.After(recent[1].Time) {
		t.Error("recent must be newest first")
	}
	if got := Persisted(recent)["D-WAN"]; got != 3 {
		t.Errorf("persisted D-WAN = %d, want 3", got)
	}
	if got := Persisted(recent[2:])["D-WAN"]; got != 1 {
		t.Errorf("persisted after a gap = %d, want 1", got)
	}
}

func TestPrune(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		if _, err := Save(dir, snap(base.Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	if err := prune(diagDir(dir), 3); err != nil {
		t.Fatal(err)
	}
	names, _ := listSnapshots(diagDir(dir))
	if len(names) != 3 || !strings.Contains(names[0], "000002") {
		t.Errorf("prune should keep the newest 3, got %v", names)
	}
}

func TestReport(t *testing.T) {
	s := snap(time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC), "D-WAN")
	s.Unavailable = []Unavailable{{"router CPU", "no collector configured"}}
	s.Bloat = &Bloat{Time: s.Time, UnloadedAvgMS: 10, LoadedAvgMS: 200, Scheduler: "fifo"}
	loc, _ := time.LoadLocation("Asia/Dhaka")
	md := Report(s, loc)
	for _, w := range []string{"Confidence:", "Possible", "Evidence", "Next step", "Not measured", "router CPU", "Latency under load", "16:00:00", "not proof"} {
		if !strings.Contains(md, w) {
			t.Errorf("report missing %q:\n%s", w, md)
		}
	}
}

func TestBloatGuards(t *testing.T) {
	dir := t.TempDir()
	c := BloatConfig{Server: "10.0.0.1", Duration: 6 * time.Second, MinInterval: time.Hour, StateDir: dir}
	if err := c.checkAllowed(time.Now()); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Errorf("unacknowledged run allowed: %v", err)
	}
	c.Acknowledge = true
	c.Duration = time.Second
	if err := c.checkAllowed(time.Now()); err == nil {
		t.Error("too-short duration allowed")
	}
	c.Duration = 6 * time.Second
	if err := c.checkAllowed(time.Now()); err != nil {
		t.Fatalf("first run refused: %v", err)
	}
	_ = os.MkdirAll(diagDir(dir), 0o700)
	_ = os.WriteFile(lastBloatPath(dir), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600)
	if err := c.checkAllowed(time.Now()); err == nil || !strings.Contains(err.Error(), "minimum interval") {
		t.Errorf("rate limit not enforced: %v", err)
	}
	c.MinInterval = 0
	if err := c.checkAllowed(time.Now()); err != nil {
		t.Errorf("zero interval should allow: %v", err)
	}
}

func TestRunBufferbloatRefusesWithoutAck(t *testing.T) {
	fake := &execx.Fake{}
	_, err := RunBufferbloat(context.Background(), fake, BloatConfig{Server: "10.0.0.1", Duration: 6 * time.Second, StateDir: t.TempDir()})
	if err == nil || len(fake.Calls) != 0 {
		t.Fatalf("must refuse before running anything: err=%v calls=%d", err, len(fake.Calls))
	}
}

func TestCompareBloat(t *testing.T) {
	got := CompareBloat(&Bloat{LoadedAvgMS: 200, Scheduler: "fifo", UpMbit: 19, DownMbit: 19}, &Bloat{LoadedAvgMS: 20, Scheduler: "cake", UpMbit: 19, DownMbit: 19})
	if !strings.Contains(got, "90% lower") {
		t.Errorf("got %q", got)
	}
	if CompareBloat(nil, nil) != "no comparison available" {
		t.Error("nil comparison")
	}
}

func TestConfigValidation(t *testing.T) {
	good := &Config{Version: 1, External: []Target{{Name: "a", Target: "10.0.0.1"}},
		DNS: DNSConfig{Query: "x.test", Resolvers: []Target{{Name: "p", Target: "10.0.0.2", Primary: true}}}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Config){
		"no externals":  func(c *Config) { c.External = nil },
		"bad ip":        func(c *Config) { c.External[0].Target = "example.com" },
		"duplicate":     func(c *Config) { c.External = append(c.External, c.External[0]) },
		"bad medium":    func(c *Config) { c.LANDevices = []Target{{Name: "d", Target: "10.0.0.3", Medium: "fibre"}} },
		"bad tcp":       func(c *Config) { c.TCP = []Target{{Name: "t", Target: "10.0.0.3"}} },
		"dns no query":  func(c *Config) { c.DNS.Query = "" },
		"bad link kind": func(c *Config) { c.Links = []LinkSpec{{Iface: "x", Kind: "token-ring"}} },
		"bad version":   func(c *Config) { c.Version = 9 },
	} {
		c := *good
		c.External = append([]Target(nil), good.External...)
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
