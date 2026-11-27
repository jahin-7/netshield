package corr

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jahin-7/netshield/internal/dnsfilter"
	"github.com/jahin-7/netshield/internal/ids"
)

var t0 = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

func testCfg() *Config {
	return &Config{Version: 1, WindowSec: 120, SkewToleranceSec: 30, LargeUploadBytes: 1 << 20,
		BenignDomains: []string{"ubuntu.com"}, BatchSize: 3, RetentionDays: 90}
}

func newIngestor(t *testing.T, cfg *Config) *Ingestor {
	t.Helper()
	db, err := OpenDB(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &Ingestor{DB: db, Cfg: cfg, LAN: netip.MustParsePrefix("10.99.1.0/24"), Gateway: netip.MustParseAddr("10.99.1.1")}
}

func ts(d time.Duration) string { return t0.Add(d).Format("2006-01-02T15:04:05.000000-0700") }

func TestParseEVE(t *testing.T) {
	dns := `{"timestamp":"` + ts(0) + `","event_type":"dns","src_ip":"10.99.1.1","src_port":53,"dest_ip":"10.99.1.11","dest_port":40000,"proto":"UDP",` +
		`"dns":{"version":3,"type":"response","rcode":"NOERROR","queries":[{"rrname":"Update.Ubuntu.com","rrtype":"A"}],"answers":[{"rrname":"update.ubuntu.com","rrtype":"A","rdata":"10.99.100.1"}]}}`
	r, err := ParseEVE([]byte(dns))
	if err != nil || r.Kind != KindDNS || !r.Response || r.QName != "update.ubuntu.com" || len(r.Answers) != 1 || r.Answers[0] != "10.99.100.1" {
		t.Fatalf("dns: %+v %v", r, err)
	}
	flow := `{"timestamp":"` + ts(10*time.Second) + `","event_type":"flow","src_ip":"10.99.1.11","src_port":5000,"dest_ip":"10.99.100.1","dest_port":80,"proto":"TCP",` +
		`"flow":{"bytes_toserver":2000000,"bytes_toclient":500,"start":"` + ts(2*time.Second) + `","age":8,"state":"closed"}}`
	r, err = ParseEVE([]byte(flow))
	if err != nil || r.Kind != KindConn || r.OrigBytes != 2000000 || r.TS != t0.Add(2*time.Second).UnixMilli() || r.Proto != "tcp" {
		t.Fatalf("flow: %+v %v", r, err)
	}
	tls := `{"timestamp":"` + ts(0) + `","event_type":"tls","src_ip":"10.99.1.11","src_port":5001,"dest_ip":"10.99.100.1","dest_port":443,"proto":"TCP","tls":{"sni":"a.example","version":"TLS 1.3"}}`
	if r, err = ParseEVE([]byte(tls)); err != nil || r.SNI != "a.example" {
		t.Fatalf("tls: %+v %v", r, err)
	}
	req := `{"timestamp":"` + ts(0) + `","event_type":"dns","src_ip":"10.99.1.11","src_port":4,"dest_ip":"10.99.1.1","dest_port":53,"proto":"UDP","dns":{"version":3,"type":"request","queries":[{"rrname":"a.example","rrtype":"A"}]}}`
	if _, err := ParseEVE([]byte(req)); err != ErrIgnored {
		t.Errorf("dns request kept: %v", err)
	}
	for _, c := range []string{`{"event_type":"alert"}`, `{"event_type":"stats"}`} {
		if _, err := ParseEVE([]byte(c)); err != ErrIgnored {
			t.Errorf("%s: %v, want ErrIgnored", c, err)
		}
	}
	for _, c := range []string{`not json`, `{"event_type":"flow","timestamp":"bad","src_ip":"1.1.1.1","dest_ip":"2.2.2.2","flow":{}}`,
		`{"event_type":"flow","timestamp":"` + ts(0) + `","flow":{}}`} {
		if _, err := ParseEVE([]byte(c)); err == nil || err == ErrIgnored {
			t.Errorf("%s accepted", c)
		}
	}
}

func TestParseEVEIgnoresPayload(t *testing.T) {
	line := `{"timestamp":"` + ts(0) + `","event_type":"flow","src_ip":"10.99.1.11","src_port":1,"dest_ip":"10.99.100.1","dest_port":80,"proto":"TCP",` +
		`"payload":"SECRETPAYLOAD","payload_printable":"SECRETPAYLOAD","flow":{"bytes_toserver":1,"bytes_toclient":1,"start":"` + ts(0) + `","age":1,"state":"new"}}`
	r, _ := ParseEVE([]byte(line))
	if fmt.Sprintf("%+v", r) == "" || strings.Contains(fmt.Sprintf("%+v", r), "SECRETPAYLOAD") {
		t.Fatal("payload leaked into the record")
	}
}

func TestParseZeek(t *testing.T) {
	conn := `{"ts":1795867200.5,"uid":"C1","id.orig_h":"10.99.1.11","id.orig_p":4444,"id.resp_h":"10.99.100.1","id.resp_p":80,"proto":"tcp","duration":2.5,"orig_bytes":10,"resp_bytes":20,"conn_state":"SF"}`
	r, err := ParseZeek("conn", []byte(conn))
	if err != nil || r.Kind != KindConn || r.TS != 1795867200500 || r.DurMS != 2500 || r.OrigBytes != 10 {
		t.Fatalf("conn: %+v %v", r, err)
	}
	dns := `{"ts":"2026-11-27T12:00:00.000000Z","id.orig_h":"10.99.1.11","id.orig_p":4000,"id.resp_h":"10.99.1.1","id.resp_p":53,"proto":"udp","query":"X.Example","qtype_name":"A","rcode_name":"NOERROR","answers":["10.99.100.2","cname.example"]}`
	r, err = ParseZeek("dns", []byte(dns))
	if err != nil || r.QName != "x.example" || len(r.Answers) != 2 || r.Response || r.TS != t0.UnixMilli() {
		t.Fatalf("dns: %+v %v", r, err)
	}
	ssl := `{"ts":1795867200.0,"id.orig_h":"10.99.1.11","id.orig_p":4001,"id.resp_h":"10.99.100.1","id.resp_p":443,"version":"TLSv13","server_name":"Host.Example"}`
	if r, err = ParseZeek("ssl", []byte(ssl)); err != nil || r.SNI != "host.example" {
		t.Fatalf("ssl: %+v %v", r, err)
	}
	if _, err := ParseZeek("weird", []byte(conn)); err != ErrIgnored {
		t.Error("unknown log not ignored")
	}
	for _, c := range []string{`{`, `{"ts":"x","id.orig_h":"1.1.1.1","id.resp_h":"2.2.2.2"}`, `{"ts":1.5}`} {
		if _, err := ParseZeek("conn", []byte(c)); err == nil {
			t.Errorf("%s accepted", c)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"timestamp":"2026-11-27T12:00:00.000000+0000","event_type":"dns","src_ip":"1.1.1.1","dest_ip":"2.2.2.2","dns":{"type":"response","queries":[{"rrname":"a"}]}}`))
	f.Add([]byte(`{"ts":1.5,"id.orig_h":"1.1.1.1","id.resp_h":"2.2.2.2","query":"a"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseEVE(b)
		for _, l := range []string{"conn", "dns", "ssl"} {
			_, _ = ParseZeek(l, b)
		}
	})
}

func writeLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
}

func flowLine(src string, sp int, dst string, dp int, up int64, start time.Duration) string {
	return fmt.Sprintf(`{"timestamp":"%s","event_type":"flow","src_ip":"%s","src_port":%d,"dest_ip":"%s","dest_port":%d,"proto":"TCP","flow":{"bytes_toserver":%d,"bytes_toclient":1,"start":"%s","age":1,"state":"closed"}}`,
		ts(start+time.Second), src, sp, dst, dp, up, ts(start))
}

func TestIngestExactlyOnceAndPartialLines(t *testing.T) {
	in := newIngestor(t, testCfg())
	path := filepath.Join(t.TempDir(), "eve.json")
	var lines []string
	for i := 0; i < 7; i++ {
		lines = append(lines, flowLine("10.99.1.11", 1000+i, "10.99.100.1", 80, 5, time.Duration(i)*time.Second))
	}
	lines = append(lines, "garbage", `{"event_type":"alert"}`)
	partial := flowLine("10.99.1.11", 9999, "10.99.100.1", 80, 5, 0)
	writeLines(t, path, strings.Join(lines, "\n")+"\n"+partial[:40])
	m, err := in.Ingest(context.Background(), path, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if m.Stored["suricata/conn"] != 7 || m.Malformed != 1 || m.Ignored != 1 {
		t.Fatalf("metrics %+v", m)
	}
	// Same file again: nothing new. Complete the partial line: exactly one more.
	m, _ = in.Ingest(context.Background(), path, t0.Add(time.Minute))
	if len(m.Stored) != 0 {
		t.Fatalf("re-read stored %+v", m)
	}
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	fmt.Fprintln(f, partial[40:])
	f.Close()
	m, _ = in.Ingest(context.Background(), path, t0.Add(time.Minute))
	if m.Stored["suricata/conn"] != 1 {
		t.Fatalf("completed line: %+v", m)
	}
	recs, _ := in.DB.ListMeta(MetaFilter{FromMS: 0, Limit: 100})
	if len(recs) != 8 {
		t.Fatalf("%d records stored, want 8", len(recs))
	}
	// Truncation restarts from the beginning.
	writeLines(t, path, flowLine("10.99.1.12", 1, "10.99.100.1", 80, 5, 0)+"\n")
	m, _ = in.Ingest(context.Background(), path, t0.Add(time.Minute))
	if m.Stored["suricata/conn"] != 1 {
		t.Fatalf("after truncation: %+v", m)
	}
}

func TestIngestOversizeLine(t *testing.T) {
	in := newIngestor(t, testCfg())
	path := filepath.Join(t.TempDir(), "eve.json")
	writeLines(t, path, strings.Repeat("x", 200_000)+"\n"+flowLine("10.99.1.11", 1, "10.99.100.1", 80, 5, 0)+"\n")
	m, err := in.Ingest(context.Background(), path, t0.Add(time.Minute))
	if err != nil || m.Oversize != 1 || m.Stored["suricata/conn"] != 1 {
		t.Fatalf("%+v %v", m, err)
	}
}

func TestAttribution(t *testing.T) {
	in := newIngestor(t, testCfg())
	for _, c := range []struct {
		src, dst, dev string
		amb           bool
	}{
		{"10.99.1.11", "10.99.100.1", "10.99.1.11", false},
		{"10.99.100.1", "10.99.1.12", "10.99.1.12", false},
		{"10.99.1.1", "10.99.100.1", "", true},           // the gateway itself
		{"10.99.0.2", "10.99.100.1", "", true},           // post-NAT: no LAN side
		{"10.99.1.11", "10.99.1.12", "", true},           // LAN to LAN: both sides are clients
		{"10.99.1.1", "10.99.1.11", "10.99.1.11", false}, // gateway talking to a client
	} {
		dev, amb := in.Attribute(c.src, c.dst)
		if dev != c.dev || amb != c.amb {
			t.Errorf("%s -> %s = %q,%v want %q,%v", c.src, c.dst, dev, amb, c.dev, c.amb)
		}
	}
}

func TestSkewCorrectionAndFutureFlag(t *testing.T) {
	cfg := testCfg()
	cfg.SkewMS = map[string]int64{SourceZeek: -3_600_000 + 1000}
	in := newIngestor(t, cfg)
	zdir := t.TempDir()
	cfg.ZeekDir = zdir
	// Zeek's clock is an hour fast; the correction brings it to within a second.
	fast := float64(t0.Add(time.Hour).UnixMilli()) / 1000
	writeLines(t, filepath.Join(zdir, "conn.log"),
		fmt.Sprintf(`{"ts":%f,"id.orig_h":"10.99.1.11","id.orig_p":1,"id.resp_h":"10.99.100.1","id.resp_p":80,"proto":"tcp","orig_bytes":1,"resp_bytes":1}`, fast)+"\n")
	m, err := in.Ingest(context.Background(), "", t0)
	if err != nil || m.Stored["zeek/conn"] != 1 || m.Future != 0 {
		t.Fatalf("corrected record: %+v %v", m, err)
	}
	recs, _ := in.DB.ListMeta(MetaFilter{Limit: 10})
	if len(recs) != 1 || recs[0].TS != t0.UnixMilli()+1000 {
		t.Fatalf("record time not corrected: %+v", recs)
	}
	// Without correction the same record is flagged and excluded from context.
	in2 := newIngestor(t, testCfg())
	in2.Cfg.ZeekDir = zdir
	m, _ = in2.Ingest(context.Background(), "", t0)
	if m.Future != 1 {
		t.Fatalf("future-dated record not flagged: %+v", m)
	}
	if recs, _ := in2.DB.ListMeta(MetaFilter{Limit: 10}); len(recs) != 0 {
		t.Fatalf("future-dated record leaked into correlation: %+v", recs)
	}
}

func TestEstimateSkew(t *testing.T) {
	var a, b []Meta
	for i := 0; i < 5; i++ {
		m := Meta{Kind: KindConn, SrcIP: "10.99.1.11", SrcPort: 1000 + i, DstIP: "10.99.100.1", DstPort: 80, Proto: "tcp", TS: int64(i) * 1000}
		a = append(a, m)
		m.TS += 4200 // zeek runs 4.2 s ahead
		b = append(b, m)
	}
	if ms, ok := EstimateSkew(a, b); !ok || ms != 4200 {
		t.Fatalf("skew = %d, %v", ms, ok)
	}
	if _, ok := EstimateSkew(a[:2], b[:2]); ok {
		t.Error("two pairs are not enough evidence")
	}
}

type fakeAlerts []ids.StoredEvent

func (f fakeAlerts) Alerts(int) ([]ids.StoredEvent, error) { return f, nil }

type fakeDNS []dnsfilter.QueryRecord

func (f fakeDNS) Queries(ip string, from, to int64) ([]dnsfilter.QueryRecord, error) {
	var out []dnsfilter.QueryRecord
	for _, q := range f {
		if q.ClientIP == ip && q.TS >= from && q.TS <= to {
			out = append(out, q)
		}
	}
	return out, nil
}

func alert(id int64, dev, remote string, level string, count int) ids.StoredEvent {
	sev := map[string]int{"high": 1, "medium": 2, "low": 3}[level]
	return ids.StoredEvent{ID: id, Time: t0.UnixMilli(), LastTime: t0.UnixMilli(), Count: count, SrcIP: dev, DstIP: remote, DstPort: 80, Proto: "tcp",
		SID: 9000001, Signature: "TEST marker", Severity: sev, Level: level, DeviceIP: dev, DeviceName: "lan1"}
}

func engine(t *testing.T, alerts []ids.StoredEvent, dns fakeDNS) (*Engine, *Ingestor) {
	in := newIngestor(t, testCfg())
	return &Engine{DB: in.DB, Cfg: in.Cfg, Alerts: fakeAlerts(alerts), DNS: dns, LAN: in.LAN, Gateway: in.Gateway}, in
}

func reasonPts(f *Finding, rule string) (int, bool) {
	for _, r := range f.Reasons {
		if r.Rule == rule {
			return r.Points, true
		}
	}
	return 0, false
}

func TestScoreAlertOnly(t *testing.T) {
	e, _ := engine(t, nil, nil)
	f, _ := e.Score(alert(1, "10.99.1.11", "10.99.100.1", "medium", 1), nil, 1)
	if f.Score != 25 || f.Level != "low" || f.Confidence != ConfAlertOnly {
		t.Fatalf("%+v", f)
	}
	if _, ok := reasonPts(f, "no-dns-visibility"); !ok {
		t.Error("missing data must be stated, not guessed")
	}
	if _, ok := reasonPts(f, "direct-ip-connection"); ok {
		t.Error("direct-IP rule fired without DNS visibility")
	}
}

func TestScoreCorroboration(t *testing.T) {
	dns := fakeDNS{{TS: t0.Unix() - 5, ClientIP: "10.99.1.11", QName: "bad.example", QType: "A", Decision: "blocked", Reason: "feed:test"}}
	e, in := engine(t, nil, dns)
	if err := in.write("k", []pending{
		{rec: &Rec{Kind: KindConn, Source: SourceEVE, TS: t0.UnixMilli() - 3000, SrcIP: "10.99.1.11", DstIP: "10.99.100.1", DstPort: 80, Proto: "tcp", OrigBytes: 5 << 20}},
	}, 1, t0); err != nil {
		t.Fatal(err)
	}
	f, err := e.Score(alert(1, "10.99.1.11", "10.99.100.1", "high", 6), []string{"10.99.1.11", "10.99.1.12"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	// 40 severity + 10 repeated + 20 blocked lookup + 10 direct IP + 15 upload + 10 widespread
	if f.Score != 100 || f.Level != "high" || f.Confidence != ConfCorroborated {
		t.Fatalf("score %d %s %s: %+v", f.Score, f.Level, f.Confidence, f.Reasons)
	}
	sum := 0
	for _, r := range f.Reasons {
		sum += r.Points
	}
	if sum != 105 {
		t.Errorf("reasons sum to %d, want 105 (clamped to 100)", sum)
	}
	if len(f.Evidence) < 3 {
		t.Errorf("evidence thin: %+v", f.Evidence)
	}
}

func TestBenignUpdateLowersScore(t *testing.T) {
	e, in := engine(t, nil, nil)
	dnsRec := &Rec{Kind: KindDNS, Source: SourceEVE, TS: t0.UnixMilli() - 2000, SrcIP: "10.99.1.1", DstIP: "10.99.1.11", Proto: "udp",
		QName: "archive.ubuntu.com", Answers: []string{"10.99.100.1"}, Response: true}
	if err := in.write("k", []pending{{rec: dnsRec}}, 1, t0); err != nil {
		t.Fatal(err)
	}
	base, _ := e.Score(alert(1, "10.99.1.11", "10.99.100.9", "high", 1), nil, 1)
	upd, _ := e.Score(alert(2, "10.99.1.11", "10.99.100.1", "high", 1), nil, 1)
	if p, ok := reasonPts(upd, "benign-update-host"); !ok || p >= 0 {
		t.Fatalf("benign rule missing: %+v", upd.Reasons)
	}
	if upd.Score >= base.Score {
		t.Errorf("update traffic scored %d, unrelated %d", upd.Score, base.Score)
	}
	if upd.Score <= 0 {
		t.Error("a high-severity alert must not vanish because of a benign host")
	}
	if upd.Confidence == ConfCorroborated {
		t.Error("a benign explanation is not corroboration")
	}
}

func TestNATAndGatewayAmbiguity(t *testing.T) {
	e, _ := engine(t, nil, nil)
	for _, dev := range []string{"", "10.99.1.1"} {
		a := alert(1, dev, "10.99.100.1", "high", 20)
		a.DeviceIP = dev
		f, _ := e.Score(a, []string{"10.99.1.11", "10.99.1.12"}, 5)
		if f.Attribution != "ambiguous" || f.Confidence != ConfAmbiguous || f.DeviceIP != "" {
			t.Fatalf("device %q: %+v", dev, f)
		}
		if f.Score > 50 || f.Level == "high" {
			t.Errorf("ambiguous alert scored %d (%s), cap is 50", f.Score, f.Level)
		}
	}
}

func TestSkewWindowCorrelation(t *testing.T) {
	// A DNS record 90 s before the alert is in the window; 200 s before is not.
	e, in := engine(t, nil, nil)
	mk := func(off time.Duration, ip string) pending {
		return pending{rec: &Rec{Kind: KindDNS, Source: SourceZeek, TS: t0.Add(off).UnixMilli(), SrcIP: "10.99.1.11", DstIP: "10.99.1.1", Proto: "udp",
			QName: "x.example", Answers: []string{ip}}}
	}
	if err := in.write("k", []pending{mk(-90*time.Second, "10.99.100.1"), mk(-200*time.Second, "10.99.100.2")}, 1, t0); err != nil {
		t.Fatal(err)
	}
	near, _ := e.Score(alert(1, "10.99.1.11", "10.99.100.1", "low", 1), nil, 1)
	far, _ := e.Score(alert(2, "10.99.1.11", "10.99.100.2", "low", 1), nil, 1)
	if _, ok := reasonPts(near, "dns-explains-connection"); !ok {
		t.Errorf("in-window DNS not used: %+v", near.Reasons)
	}
	if _, ok := reasonPts(far, "dns-explains-connection"); ok {
		t.Errorf("out-of-window DNS used: %+v", far.Reasons)
	}
}

func TestRunIsIdempotentAndDeterministic(t *testing.T) {
	al := []ids.StoredEvent{alert(1, "10.99.1.11", "10.99.100.1", "high", 1), alert(2, "10.99.1.12", "10.99.100.1", "low", 1)}
	e, in := engine(t, al, nil)
	first, err := e.Run(t0)
	if err != nil || len(first) != 2 {
		t.Fatal(first, err)
	}
	second, _ := e.Run(t0.Add(time.Hour))
	list, _ := in.DB.ListFindings(FindingFilter{})
	if len(list) != 2 {
		t.Fatalf("re-run duplicated findings: %d", len(list))
	}
	for i := range first {
		if first[i].Score != second[i].Score || fmt.Sprint(first[i].Reasons) != fmt.Sprint(second[i].Reasons) {
			t.Errorf("non-deterministic finding %d", first[i].AlertID)
		}
	}
	if list[0].Score < list[1].Score {
		t.Error("findings must be sorted highest score first")
	}
}

func TestConfigValidate(t *testing.T) {
	if err := testCfg().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Config){
		"version": func(c *Config) { c.Version = 2 }, "window": func(c *Config) { c.WindowSec = 1 },
		"upload": func(c *Config) { c.LargeUploadBytes = 10 }, "source": func(c *Config) { c.SkewMS = map[string]int64{"x": 1} },
		"skew": func(c *Config) { c.SkewMS = map[string]int64{SourceZeek: 99_999_999} }, "domain": func(c *Config) { c.BenignDomains = []string{"*.x.com"} },
	} {
		c := testCfg()
		mut(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPrune(t *testing.T) {
	in := newIngestor(t, testCfg())
	old := &Rec{Kind: KindConn, Source: SourceEVE, TS: t0.AddDate(0, 0, -100).UnixMilli(), SrcIP: "10.99.1.11", DstIP: "10.99.100.1", Proto: "tcp"}
	cur := &Rec{Kind: KindConn, Source: SourceEVE, TS: t0.UnixMilli(), SrcIP: "10.99.1.11", DstIP: "10.99.100.1", Proto: "tcp"}
	if err := in.write("k", []pending{{rec: old}, {rec: cur}}, 1, t0); err != nil {
		t.Fatal(err)
	}
	if n, err := in.DB.PruneMeta(t0, 90); err != nil || n != 1 {
		t.Fatalf("pruned %d, %v", n, err)
	}
}

func TestInboundAlertsSkipLookupRules(t *testing.T) {
	// An external host attacks a LAN server: no DNS lookup by the server is expected.
	dns := fakeDNS{{TS: t0.Unix() - 5, ClientIP: "10.99.1.11", QName: "x.example", QType: "A", Decision: "allowed"}}
	e, in := engine(t, nil, dns)
	if err := in.write("k", []pending{{rec: &Rec{Kind: KindConn, Source: SourceZeek, TS: t0.UnixMilli() - 1000, SrcIP: "10.99.100.9", DstIP: "10.99.1.11",
		DstPort: 80, Proto: "tcp", OrigBytes: 100, RespBytes: 5 << 20}}}, 1, t0); err != nil {
		t.Fatal(err)
	}
	a := alert(1, "10.99.1.11", "10.99.100.9", "high", 1)
	a.SrcIP, a.DstIP = "10.99.100.9", "10.99.1.11"
	f, _ := e.Score(a, nil, 4)
	if _, ok := reasonPts(f, "direct-ip-connection"); ok {
		t.Errorf("direct-IP rule applied to an inbound connection: %+v", f.Reasons)
	}
	if _, ok := reasonPts(f, "inbound-initiated"); !ok {
		t.Error("inbound case not stated")
	}
	if p, ok := reasonPts(f, "large-upload"); !ok || p <= 0 {
		t.Errorf("data the server sent back to the attacker was not counted: %+v", f.Reasons)
	}
	if p, ok := reasonPts(f, "persistent-remote"); !ok || p != 15 || f.Confidence != ConfCorroborated {
		t.Errorf("persistent remote: %+v %s", f.Reasons, f.Confidence)
	}
	// Two signatures from one remote is not yet persistence.
	f2, _ := e.Score(a, nil, 2)
	if _, ok := reasonPts(f2, "persistent-remote"); ok {
		t.Error("persistence fired on two signatures")
	}
}

func TestAttackResponseCategory(t *testing.T) {
	e, _ := engine(t, nil, nil)
	a := alert(1, "10.99.1.11", "10.99.100.1", "medium", 1)
	a.Signature = "ET ATTACK_RESPONSE Output of id command from HTTP server"
	f, _ := e.Score(a, nil, 1)
	plain, _ := e.Score(alert(2, "10.99.1.11", "10.99.100.1", "medium", 1), nil, 1)
	if p, ok := reasonPts(f, "attack-response"); !ok || p != 25 || f.Score != plain.Score+25 || f.Confidence != ConfCorroborated {
		t.Fatalf("%+v vs %+v", f, plain)
	}
	a.Signature = "ET INFO something about ATTACK_RESPONSE"
	if f, _ := e.Score(a, nil, 1); f.Score != plain.Score {
		t.Error("rule matched outside the category field")
	}
}
