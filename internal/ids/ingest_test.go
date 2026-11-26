package ids

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func alertLine(ts time.Time, src, dst string, sid int, sev int, dport int) string {
	m := map[string]any{
		"timestamp": ts.Format("2006-01-02T15:04:05.000000-0700"), "flow_id": 1000 + sid, "in_iface": "nsl-br0", "event_type": "alert",
		"src_ip": src, "src_port": 40000, "dest_ip": dst, "dest_port": dport, "proto": "TCP", "community_id": "1:abc=",
		"alert":     map[string]any{"action": "allowed", "gid": 1, "signature_id": sid, "rev": 1, "signature": fmt.Sprintf("SIG %d", sid), "category": "Test", "severity": sev},
		"direction": "to_server", "payload": "c2VjcmV0",
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func statsLine(ts time.Time, pkts, drops int) string {
	return fmt.Sprintf(`{"timestamp":%q,"event_type":"stats","stats":{"capture":{"kernel_packets":%d,"kernel_drops":%d},"detect":{"engines":[{"rules_loaded":4,"rules_failed":0}]}}}`,
		ts.Format("2006-01-02T15:04:05.000000-0700"), pkts, drops)
}

func testIngestor(t *testing.T) (*Ingestor, string) {
	t.Helper()
	db, err := OpenDB(filepath.Join(t.TempDir(), "ids.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	in := &Ingestor{
		DB: db, LAN: netip.MustParsePrefix("10.99.1.0/24"),
		Names: map[string]string{"10.99.1.11": "lan1-laptop"},
		Cfg:   &Config{QueueSize: 64, BatchSize: 8, DedupWindowSec: 60, RetentionDays: 90},
	}
	return in, filepath.Join(t.TempDir(), "eve.json")
}

func write(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, l := range lines {
		if _, err := f.WriteString(l); err != nil {
			t.Fatal(err)
		}
	}
}

var t0 = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

func TestIngestAttributionAndSchema(t *testing.T) {
	in, path := testIngestor(t)
	write(t, path,
		alertLine(t0, "10.99.1.11", "10.99.100.1", 9000001, 3, 8080)+"\n",
		alertLine(t0.Add(time.Second), "10.99.100.1", "10.99.1.12", 9000004, 1, 40000)+"\n", // inbound: the device is the destination
		alertLine(t0.Add(2*time.Second), "203.0.113.5", "203.0.113.9", 9000003, 2, 80)+"\n", // neither side is on the LAN
		statsLine(t0, 1234, 7)+"\n",
		`{"timestamp":"2026-11-26T12:00:00.000000+0000","event_type":"flow","src_ip":"1.1.1.1"}`+"\n")
	m, err := in.Ingest(context.Background(), path, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if m.Lines != 5 || m.Alerts != 3 || m.Stored != 3 || m.StatsEvents != 1 || m.Ignored != 1 || m.Malformed != 0 {
		t.Errorf("metrics = %+v", m)
	}
	evs, _ := in.DB.ListEvents(EventFilter{Limit: 10})
	by := map[int64]StoredEvent{}
	for _, e := range evs {
		by[e.SID] = e
	}
	if e := by[9000001]; e.DeviceIP != "10.99.1.11" || e.DeviceName != "lan1-laptop" || e.Level != "low" || e.Direction != "to_server" || e.Count != 1 || e.RawOffset == 0 {
		t.Errorf("outbound alert: %+v", e)
	}
	if e := by[9000004]; e.DeviceIP != "10.99.1.12" || e.DeviceName != "" || e.Level != "high" {
		t.Errorf("inbound alert must be attributed to the LAN-side address: %+v", e)
	}
	if e := by[9000003]; e.DeviceIP != "" || e.Level != "medium" {
		t.Errorf("non-LAN alert must have no device: %+v", e)
	}
	raw, _ := json.Marshal(evs)
	if strings.Contains(string(raw), "c2VjcmV0") || strings.Contains(string(raw), "payload") {
		t.Errorf("payload leaked into stored events: %s", raw)
	}
	st, _ := in.DB.LatestStats()
	if st == nil || st.KernelPackets != 1234 || st.KernelDrops != 7 || st.RulesLoaded != 4 {
		t.Errorf("stats = %+v", st)
	}
	if got, _ := in.DB.ListEvents(EventFilter{DeviceIP: "10.99.1.11"}); len(got) != 1 {
		t.Errorf("device filter: %d", len(got))
	}
	if got, _ := in.DB.ListEvents(EventFilter{Level: "high"}); len(got) != 1 || got[0].SID != 9000004 {
		t.Errorf("level filter: %+v", got)
	}
}

func TestEachLineIsStoredOnceAndPartialLinesWait(t *testing.T) {
	in, path := testIngestor(t)
	full := alertLine(t0, "10.99.1.11", "10.99.100.1", 9000001, 3, 8080)
	second := alertLine(t0.Add(time.Hour), "10.99.1.11", "10.99.100.1", 9000002, 3, 53)
	write(t, path, full+"\n", second[:len(second)/2]) // the second line is half written
	if m, _ := in.Ingest(context.Background(), path, t0); m.Alerts != 1 {
		t.Fatalf("first pass alerts = %d", m.Alerts)
	}
	if m, _ := in.Ingest(context.Background(), path, t0); m.Lines != 0 {
		t.Errorf("re-reading the same data stored %d lines", m.Lines)
	}
	write(t, path, second[len(second)/2:]+"\n")
	if m, _ := in.Ingest(context.Background(), path, t0); m.Alerts != 1 || m.Malformed != 0 {
		t.Errorf("completed line: %+v", m)
	}
	if evs, _ := in.DB.ListEvents(EventFilter{}); len(evs) != 2 {
		t.Errorf("events = %d, want 2", len(evs))
	}
	// truncation resets the position
	if err := os.WriteFile(path, []byte(alertLine(t0.Add(2*time.Hour), "10.99.1.11", "10.99.100.1", 9000003, 2, 22)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if m, _ := in.Ingest(context.Background(), path, t0); m.Alerts != 1 {
		t.Errorf("after truncation: %+v", m)
	}
	if m, err := in.Ingest(context.Background(), filepath.Join(t.TempDir(), "absent.json"), t0); err != nil || m.Lines != 0 {
		t.Errorf("missing file: %+v %v", m, err)
	}
}

func TestMalformedAndOversizeLinesDoNotStopIngestion(t *testing.T) {
	in, path := testIngestor(t)
	huge := `{"event_type":"alert","padding":"` + strings.Repeat("x", 3*maxLineBytes) + `"}`
	write(t, path,
		"not json at all\n", `{"event_type":`+"\n", huge+"\n", "\x00\xff\xfe\n", "\n",
		alertLine(t0, "10.99.1.11", "10.99.100.1", 9000001, 3, 8080)+"\n",
		`{"timestamp":"bad","event_type":"alert","alert":{"signature_id":1}}`+"\n")
	m, err := in.Ingest(context.Background(), path, t0)
	if err != nil {
		t.Fatal(err)
	}
	if m.Alerts != 1 || m.Stored != 1 || m.Oversize != 1 || m.Malformed != 5 {
		t.Errorf("metrics = %+v", m)
	}
}

func TestDedupWindow(t *testing.T) {
	in, path := testIngestor(t)
	var lines []string
	for i := 0; i < 5; i++ {
		lines = append(lines, alertLine(t0.Add(time.Duration(i)*time.Second), "10.99.1.11", "10.99.100.1", 9000001, 3, 8080)+"\n")
	}
	lines = append(lines, alertLine(t0.Add(30*time.Second), "10.99.1.11", "10.99.100.1", 9000001, 3, 8080)+"\n",
		alertLine(t0.Add(40*time.Second), "10.99.1.12", "10.99.100.1", 9000001, 3, 8080)+"\n", // another device
		alertLine(t0.Add(2*time.Hour), "10.99.1.11", "10.99.100.1", 9000001, 3, 8080)+"\n")    // far outside the window
	write(t, path, lines...)
	m, _ := in.Ingest(context.Background(), path, t0)
	if m.Alerts != 8 || m.Stored != 3 || m.Deduped != 5 {
		t.Errorf("metrics = %+v", m)
	}
	evs, _ := in.DB.ListEvents(EventFilter{DeviceIP: "10.99.1.11", Limit: 10})
	if len(evs) != 2 || evs[1].Count != 6 || evs[0].Count != 1 {
		t.Errorf("dedup counts wrong: %+v", evs)
	}
	if evs[1].LastTime-evs[1].Time != 30000 {
		t.Errorf("last_time not extended: %+v", evs[1])
	}
}

func TestSuppression(t *testing.T) {
	in, path := testIngestor(t)
	now := t0
	if _, err := in.DB.AddSuppression(now, 9000001, "10.99.1.11", "", "known test host", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := in.DB.AddSuppression(now, 9000002, "", "10.99.100.0/24", "expiring", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	write(t, path,
		alertLine(t0, "10.99.1.11", "10.99.100.1", 9000001, 3, 8080)+"\n", // suppressed by source
		alertLine(t0, "10.99.1.12", "10.99.100.1", 9000001, 3, 8080)+"\n", // other source: not suppressed
		alertLine(t0, "10.99.1.12", "10.99.100.9", 9000002, 3, 53)+"\n",   // suppressed by destination network
		alertLine(t0, "10.99.1.12", "10.99.200.9", 9000002, 3, 53)+"\n")   // outside that network
	m, _ := in.Ingest(context.Background(), path, now)
	if m.Suppressed != 2 || m.Stored != 4 {
		t.Errorf("metrics = %+v", m)
	}
	visible, _ := in.DB.ListEvents(EventFilter{})
	if len(visible) != 2 {
		t.Errorf("visible events = %d, want 2", len(visible))
	}
	all, _ := in.DB.ListEvents(EventFilter{IncludeSuppressed: true})
	var flagged int
	for _, e := range all {
		if e.Suppressed {
			flagged++
			if !strings.Contains(e.SuppressReason, "suppression") {
				t.Errorf("missing reason: %+v", e)
			}
		}
	}
	if flagged != 2 {
		t.Errorf("flagged = %d", flagged)
	}
	if act, _ := in.DB.ActiveSuppressions(now.Add(2 * time.Hour)); len(act) != 1 {
		t.Errorf("expiring suppression should lapse: %+v", act)
	}
	for name, f := range map[string]func() error{
		"zero sid":    func() error { _, e := in.DB.AddSuppression(now, 0, "", "", "", time.Time{}); return e },
		"bad cidr":    func() error { _, e := in.DB.AddSuppression(now, 1, "nope", "", "", time.Time{}); return e },
		"past expiry": func() error { _, e := in.DB.AddSuppression(now, 1, "", "", "", now.Add(-time.Minute)); return e },
		"multi-line":  func() error { _, e := in.DB.AddSuppression(now, 1, "", "", "a\nb", time.Time{}); return e },
	} {
		if f() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := in.DB.RemoveSuppression(now, 1); err != nil {
		t.Fatal(err)
	}
	if err := in.DB.RemoveSuppression(now, 1); err == nil {
		t.Error("removing twice must fail")
	}
	if log, _ := in.DB.AuditLog(10); len(log) != 3 {
		t.Errorf("audit entries = %d, want 3 (two adds, one removal)", len(log))
	}
}

func TestBackpressureKeepsMemoryBoundedAndLosesNothing(t *testing.T) {
	in, path := testIngestor(t)
	in.Cfg.QueueSize, in.Cfg.BatchSize, in.Cfg.DedupWindowSec = 8, 4, 0
	const n = 2000
	var sb strings.Builder
	for i := 0; i < n; i++ {
		sb.WriteString(alertLine(t0.Add(time.Duration(i)*time.Millisecond), "10.99.1.11", "10.99.100.1", 9000001+i%7, 3, 8080+i%50) + "\n")
	}
	write(t, path, sb.String())
	in.Delay = func() { time.Sleep(time.Millisecond) } // a slow writer
	m, err := in.Ingest(context.Background(), path, t0)
	if err != nil {
		t.Fatal(err)
	}
	if m.Stored != n || m.Lines != n {
		t.Errorf("lost data: %+v", m)
	}
	if m.MaxQueue > in.Cfg.QueueSize || m.MaxQueue < in.Cfg.QueueSize/2 {
		t.Errorf("queue depth %d should fill but never exceed %d", m.MaxQueue, in.Cfg.QueueSize)
	}
}

func TestRetention(t *testing.T) {
	in, path := testIngestor(t)
	in.Cfg.RetentionDays = 30
	write(t, path,
		alertLine(t0.AddDate(0, 0, -45), "10.99.1.11", "10.99.100.1", 9000001, 3, 8080)+"\n",
		alertLine(t0.AddDate(0, 0, -5), "10.99.1.11", "10.99.100.1", 9000002, 3, 8080)+"\n")
	if _, err := in.Ingest(context.Background(), path, t0); err != nil {
		t.Fatal(err)
	}
	evs, _ := in.DB.ListEvents(EventFilter{})
	if len(evs) != 1 || evs[0].SID != 9000002 {
		t.Errorf("retention kept %+v", evs)
	}
}
