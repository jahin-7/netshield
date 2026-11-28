package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jahin-7/netshield/internal/corr"
	"github.com/jahin-7/netshield/internal/devices"
	"github.com/jahin-7/netshield/internal/diag"
	"github.com/jahin-7/netshield/internal/ids"
)

var t0 = time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)

func dhaka(t *testing.T) *time.Location {
	t.Helper()
	l, err := time.LoadLocation("Asia/Dhaka")
	if err != nil {
		t.Skip("tzdata missing")
	}
	return l
}

func base(t *testing.T, k Kind) Input {
	return Input{Kind: k, From: t0, To: t0.Add(24 * time.Hour), Now: t0.Add(25 * time.Hour), Loc: dhaka(t),
		Sources: map[string]SourceState{}}
}

func TestRejectsBadInput(t *testing.T) {
	in := base(t, "nope")
	if _, err := Build(in); err == nil {
		t.Fatal("unknown kind accepted")
	}
	in = base(t, DailyOps)
	in.To = in.From
	if _, err := Build(in); err == nil {
		t.Fatal("empty window accepted")
	}
	if _, err := Build(base(t, Incident)); err == nil {
		t.Fatal("incident without subject accepted")
	}
}

func TestUnconfiguredSourcesAreGapsNotZeros(t *testing.T) {
	r, err := Build(base(t, WeeklySec))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Sections) != 0 {
		t.Fatalf("sections invented for unconfigured sources: %+v", r.Sections)
	}
	for _, c := range r.Coverage {
		if c.Status != CovNotConfigured {
			t.Errorf("%s status %s", c.Source, c.Status)
		}
	}
	if len(r.Warnings) < len(r.Coverage) {
		t.Errorf("each gap needs a warning: %v", r.Warnings)
	}
}

func TestReadErrorIsReportedNotHidden(t *testing.T) {
	in := base(t, DailyOps)
	in.Sources[SrcDiag] = SourceState{Configured: true, Err: "database is locked"}
	r, _ := Build(in)
	found := false
	for _, c := range r.Coverage {
		if c.Source == SrcDiag && c.Status == CovError && c.Note == "database is locked" {
			found = true
		}
	}
	if !found {
		t.Fatalf("error not in coverage: %+v", r.Coverage)
	}
}

func TestNetworkStatsAndHourCoverage(t *testing.T) {
	in := base(t, WeeklyNetwork)
	in.Sources[SrcDiag] = SourceState{Configured: true}
	for _, h := range []int{0, 1, 5} {
		in.Diag = append(in.Diag, &diag.Snapshot{Time: t0.Add(time.Duration(h) * time.Hour), Host: diag.Host{CPUBusyPct: 10},
			Probes: []diag.Probe{{Class: diag.ClassExternal, Name: "cf", Target: "1.1.1.1", OK: true, Sent: 10, Recv: 10, LossPct: float64(h), RTTAvgMS: 20, RTTP95MS: 30}}})
	}
	r, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	var c Coverage
	for _, x := range r.Coverage {
		if x.Source == SrcDiag {
			c = x
		}
	}
	if c.HoursWith != 3 || c.HoursIn != 24 || c.Records != 3 {
		t.Fatalf("coverage %+v", c)
	}
	if !strings.Contains(strings.Join(r.Warnings, "|"), "3 of 24 hours") {
		t.Errorf("no gap warning: %v", r.Warnings)
	}
	row := r.Sections[0].Tables[0].Rows[0]
	if row[3] != "3" || row[5] != "2.0" || row[6] != "20.0" {
		t.Errorf("stats %v", row)
	}
}

func TestSuppressedAlertsNotCounted(t *testing.T) {
	in := base(t, WeeklySec)
	in.Sources[SrcIDS] = SourceState{Configured: true}
	in.IDS = []ids.StoredEvent{
		{Time: t0.Unix(), LastTime: t0.Unix(), Count: 3, Level: "high", Signature: "A"},
		{Time: t0.Unix(), LastTime: t0.Unix(), Count: 9, Level: "high", Signature: "B", Suppressed: true},
	}
	r, _ := Build(in)
	if got := r.Sections[0].Tables[0].Rows[0]; got[1] != "3" {
		t.Fatalf("level row %v", got)
	}
}

func TestInferredSectionsAreLabelled(t *testing.T) {
	in := base(t, WeeklySec)
	in.Sources[SrcFindings] = SourceState{Configured: true}
	in.Findings = []corr.Finding{{TS: t0.Unix(), LastTS: t0.Unix(), Signature: "S", Score: 70, Level: "high", Confidence: "alert-only"}}
	r, _ := Build(in)
	for _, s := range r.Sections {
		if s.Title == "Correlated findings" && s.Basis != Inferred {
			t.Fatalf("findings labelled %s", s.Basis)
		}
	}
}

func TestExportsAreConsistent(t *testing.T) {
	in := base(t, DailyOps)
	in.Sources[SrcDevices] = SourceState{Configured: true}
	in.Devices = []devices.Device{{MAC: "aa:bb", DisplayName: "=HYPERLINK(\"http://x\")", FirstSeen: t0.Unix(), LastSeen: t0.Unix() + 10},
		{MAC: "cc:dd", DisplayName: "Łukasz ☃ phone", FirstSeen: t0.Unix(), LastSeen: t0.Unix()}}
	r, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	j, err := Render(r, JSON)
	if err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(j, &back); err != nil || back.Schema != SchemaVersion || back.GeneratedAt != r.GeneratedAt || back.Timezone != "Asia/Dhaka" {
		t.Fatalf("json round trip: %v %+v", err, back)
	}
	c, err := Render(r, CSV)
	if err != nil {
		t.Fatal(err)
	}
	recs, err := csv.NewReader(bytes.NewReader(c)).ReadAll()
	_ = recs
	if err == nil || !strings.Contains(err.Error(), "wrong number of fields") {
		// ragged rows are expected; just make sure it parses with relaxed reading
		rd := csv.NewReader(bytes.NewReader(c))
		rd.FieldsPerRecord = -1
		if _, err := rd.ReadAll(); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Contains(string(c), ",=HYPERLINK") || strings.Contains(string(c), "\n=") {
		t.Fatal("formula not neutralised in CSV")
	}
	if !strings.Contains(string(c), "'=HYPERLINK") {
		t.Fatal("expected quoted formula")
	}
	p, err := Render(r, PDF)
	if err != nil || !bytes.HasPrefix(p, []byte("%PDF-")) || len(p) < 1000 {
		t.Fatalf("pdf: %v len %d", err, len(p))
	}
	p2, _ := Render(r, PDF)
	if !bytes.Equal(p, p2) {
		t.Error("same report rendered two different PDFs")
	}
	if _, err := Render(r, "docx"); err == nil {
		t.Fatal("unknown format accepted")
	}
}

func TestStore(t *testing.T) {
	s := &Store{Dir: t.TempDir() + "/reports"}
	in := base(t, DailyOps)
	r, _ := Build(in)
	id := ScheduledID(DailyOps, in.From)
	if err := s.Save(id, r); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(id, r); err == nil {
		t.Fatal("the same period was saved twice")
	}
	if !s.Has(id) {
		t.Fatal("Has")
	}
	got, err := s.Get(id)
	if err != nil || got.Title != r.Title {
		t.Fatalf("%v %v", got, err)
	}
	l, bad, err := s.List()
	if err != nil || bad != 0 || len(l) != 1 || !l[0].Scheduled {
		t.Fatalf("%v %d %v", l, bad, err)
	}
	for _, evil := range []string{"../x", "a/b", "", "A", "x.json"} {
		if _, err := s.Get(evil); err == nil {
			t.Errorf("accepted id %q", evil)
		}
	}
	if _, err := s.Get("m-nothing-1"); err != ErrNotFound {
		t.Errorf("missing report: %v", err)
	}
	info, _ := os.Stat(s.Dir + "/" + id + ".json")
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
}

func TestLeftoverTempFilesAreSweptButFreshOnesKept(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	old := s.Dir + "/.tmp-old"
	fresh := s.Dir + "/.tmp-fresh"
	os.WriteFile(old, []byte("x"), 0o600)
	os.WriteFile(fresh, []byte("x"), 0o600)
	past := time.Now().Add(-time.Hour)
	os.Chtimes(old, past, past)
	r, _ := Build(base(t, DailyOps))
	if err := s.Save("m-a-1", r); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); err == nil {
		t.Error("a stale temporary file was not removed")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error("a fresh temporary file (possibly another writer's) was removed")
	}
	if l, bad, _ := s.List(); len(l) != 1 || bad != 0 {
		t.Errorf("temporary files must never be listed: %v %d", l, bad)
	}
}
