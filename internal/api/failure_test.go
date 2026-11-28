package api

import (
	"context"
	"encoding/json"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jahin-7/netshield/internal/report"
)

// The report worker is killed at random moments while it builds reports, the
// way a power cut or an OOM kill would. After each kill one clean run must
// leave every scheduled report present, complete and valid, and a further run
// must have nothing left to do. The worker finishes in a few milliseconds, so
// the kill delay is in microseconds and the test checks that some kills really
// did land in the middle of the work.
func TestReportWorkerSurvivesBeingKilledRepeatedly(t *testing.T) {
	now := func() time.Time { return time.Unix(1_800_000_000, 0) }
	if dir := os.Getenv("NS_CRASH_STATE"); dir != "" {
		b := &Backend{StateDir: dir, Now: now}
		if _, err := b.RunDueReports(); err != nil {
			os.Exit(3)
		}
		os.Exit(0)
	}
	rng := rand.New(rand.NewSource(1))
	const rounds = 80
	partial, debris := 0, 0
	for i := 0; i < rounds; i++ {
		dir := t.TempDir()
		cmd := exec.Command(os.Args[0], "-test.run=TestReportWorkerSurvivesBeingKilledRepeatedly")
		cmd.Env = append(os.Environ(), "NS_CRASH_STATE="+dir)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Duration(rng.Intn(9000)) * time.Microsecond)
		cmd.Process.Kill()
		cmd.Wait()
		if n := countReports(dir); n > 0 && n < len(report.Scheduled) {
			partial++
		}
		if ents, _ := os.ReadDir(filepath.Join(dir, "reports")); ents != nil {
			for _, e := range ents {
				if strings.HasPrefix(e.Name(), ".tmp-") {
					debris++
				}
			}
		}

		b := &Backend{StateDir: dir, Now: now}
		if _, err := b.RunDueReports(); err != nil {
			t.Fatalf("round %d: the clean run after a kill failed: %v", i, err)
		}
		l, damaged, err := b.reportStore().List()
		if err != nil || damaged != 0 || len(l) != len(report.Scheduled) {
			t.Fatalf("round %d: %d reports (want %d), %d damaged, err %v", i, len(l), len(report.Scheduled), damaged, err)
		}
		for _, s := range l {
			data, err := os.ReadFile(filepath.Join(dir, "reports", s.ID+".json"))
			if err != nil || !json.Valid(data) {
				t.Fatalf("round %d: %s is not valid JSON (%v)", i, s.ID, err)
			}
		}
		if again, _ := b.RunDueReports(); len(again) != 0 {
			t.Fatalf("round %d: a finished period was built twice: %v", i, again)
		}
	}
	t.Logf("%d rounds; %d kills left only some reports behind; %d left temporary-file debris", rounds, partial, debris)
	if partial == 0 {
		t.Skip("no kill landed mid-build on this machine; the test proved nothing this time")
	}
}

// One broken database must cost one section, never the whole report.
func TestCorruptDatabaseBecomesAGapNotACrash(t *testing.T) {
	r := newRig(t)
	seedDevice(t, r)
	if err := os.MkdirAll(filepath.Join(r.dir, "ids"), 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(r.dir, "ids", "ids.db"), []byte(strings.Repeat("this is not a database ", 200)), 0o600)
	id, rep, err := r.srv.Backend.GenerateReport(report.WeeklySec, r.now.Add(-48*time.Hour), r.now.Add(-time.Hour), "", "")
	if err != nil || id == "" {
		t.Fatalf("a corrupt IDS database stopped the report: %v", err)
	}
	var ids report.Coverage
	for _, c := range rep.Coverage {
		if c.Source == report.SrcIDS {
			ids = c
		}
	}
	if ids.Status != report.CovError || ids.Note == "" {
		t.Fatalf("the corrupt database must be a stated error, got %+v", ids)
	}
	joined := strings.Join(rep.Warnings, "|")
	if !strings.Contains(joined, "could not be read") {
		t.Errorf("no warning about the unreadable source: %v", rep.Warnings)
	}
}

// With no diagnostics for most of the window (the server was off, or the ISP was
// down and probes failed to store), the report says how little it covers.
func TestOutageShowsUpAsCoverageNotAsGoodNews(t *testing.T) {
	r := newRig(t)
	if err := os.MkdirAll(filepath.Join(r.dir, "diag"), 0o700); err != nil {
		t.Fatal(err)
	}
	// one snapshot only, in a 24-hour window
	snap := `{"time":"` + r.now.Add(-5*time.Hour).UTC().Format(time.RFC3339) + `","probes":[{"class":"external","name":"cf","target":"1.1.1.1","ok":true,"sent":10,"recv":10,"rtt_avg_ms":20}],"host":{}}`
	os.WriteFile(filepath.Join(r.dir, "diag", "snapshot-"+r.now.Add(-5*time.Hour).UTC().Format("20060102T150405.000Z")+".json"), []byte(snap), 0o600)
	r.srv.Backend.DiagPath = "set"
	_, rep, err := r.srv.Backend.GenerateReport(report.DailyOps, r.now.Add(-25*time.Hour), r.now.Add(-time.Hour), "", "")
	if err != nil {
		t.Fatal(err)
	}
	var c report.Coverage
	for _, x := range rep.Coverage {
		if x.Source == report.SrcDiag {
			c = x
		}
	}
	if c.HoursWith != 1 || c.HoursIn != 24 {
		t.Fatalf("coverage %+v", c)
	}
	if !strings.Contains(strings.Join(rep.Warnings, "|"), "1 of 24 hours") {
		t.Errorf("warnings %v", rep.Warnings)
	}
}

// The worker must report a problem with its configuration rather than silently
// doing nothing.
func TestNotifyWorkerWithBrokenConfigFailsLoudly(t *testing.T) {
	r := newRig(t)
	p := filepath.Join(r.dir, "notify.json")
	os.WriteFile(p, []byte(`{"version":1,"enabled":true,"ntfy":{"url":"http://ntfy.example.com","topic":"abcdefgh12"},"min_level":"high","quiet_start":"23:00","quiet_end":"07:00","timezone":"Asia/Dhaka","cooldown_minutes":30,"max_per_hour":10,"retention_days":90}`), 0o600)
	r.srv.Backend.NotifyPath = p
	if _, err := r.srv.Backend.NotifyRun(context.Background()); err == nil || !strings.Contains(err.Error(), "plain http") {
		t.Fatalf("got %v", err)
	}
}

func countReports(dir string) int {
	ents, _ := os.ReadDir(filepath.Join(dir, "reports"))
	n := 0
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".json") {
			n++
		}
	}
	return n
}
