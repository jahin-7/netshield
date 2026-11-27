package endpoint

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

var ctx = context.Background()

const (
	macLan2 = "aa:bb:cc:00:00:12"
	macLan3 = "aa:bb:cc:00:00:13"
)

func testConfig() *Config {
	return &Config{Version: 1, SecretFile: "/etc/ns/secret", MaxSkewSeconds: 300, MaxBodyBytes: 65536, MinLevel: 3,
		Groups: []string{"syscheck", "authentication_failures"}, StaleAfterSeconds: 600, RetentionDays: 90, IgnoreManagerAlert: true}
}

type env struct {
	s     *Service
	clock time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db, err := OpenDB(filepath.Join(t.TempDir(), "e.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	e := &env{clock: time.Date(2026, 11, 27, 10, 20, 0, 0, time.UTC)}
	devs := map[string]*DeviceInfo{
		macLan2: {MAC: macLan2, IP: "10.99.1.12", Name: "Rashid laptop", Group: "family"},
		macLan3: {MAC: macLan3, IP: "10.99.1.13", Name: "Smart TV", Group: "iot"},
	}
	e.s = &Service{Cfg: testConfig(), DB: db, Now: func() time.Time { return e.clock },
		Device: func(mac string) (*DeviceInfo, bool) { d, ok := devs[strings.ToLower(mac)]; return d, ok }}
	return e
}

func alertLines(t *testing.T) [][]byte {
	t.Helper()
	b, err := os.ReadFile("../../testdata/endpoint/alerts-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Split(bytes.TrimSpace(b), []byte("\n"))
}

func handleAll(t *testing.T, e *env) map[string]Outcome {
	t.Helper()
	out := map[string]Outcome{}
	for _, l := range alertLines(t) {
		a, err := ParseAlert(l)
		if err != nil {
			t.Fatal(err)
		}
		o, err := e.s.Handle(a, "test")
		if err != nil {
			t.Fatal(err)
		}
		out[a.ID] = o
	}
	return out
}

func TestParseAlertKeepsOnlyWhatIsNeeded(t *testing.T) {
	a, err := ParseAlert(alertLines(t)[1])
	if err != nil {
		t.Fatal(err)
	}
	if a.ID != "1796033762.100002" || a.AgentID != "001" || a.AgentName != "lan2-test" || a.RuleID != "550" || a.Level != 7 ||
		a.Path != "/monitored/report.txt" || a.FIMEvent != "modified" || a.Size != 31 ||
		a.SHA256 != "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae" ||
		!a.Time.Equal(time.Date(2026, 11, 27, 10, 16, 2, 456000000, time.UTC)) {
		t.Fatalf("%+v", a)
	}
	// Raw log text is never read, so it cannot be stored.
	if strings.Contains(strings.ToLower(strings.Join([]string{a.Description, a.Path}, " ")), "mode: realtime") {
		t.Error("full_log leaked into the parsed alert")
	}
	for name, bad := range map[string]string{
		"not json": "nope", "empty": "{}", "no agent": `{"id":"1","rule":{"id":"5"},"timestamp":"2026-11-27T10:15:30.123+0000"}`,
		"bad id":   `{"id":"../x","rule":{"id":"5"},"agent":{"id":"001"},"timestamp":"2026-11-27T10:15:30.123+0000"}`,
		"bad time": `{"id":"1","rule":{"id":"5"},"agent":{"id":"001"},"timestamp":"yesterday"}`,
	} {
		if _, err := ParseAlert([]byte(bad)); !errors.Is(err, ErrNotAlert) {
			t.Errorf("%s: %v", name, err)
		}
	}
	long := `{"id":"1","timestamp":"2026-11-27T10:15:30.123+0000","rule":{"id":"5","level":5,"description":"` + strings.Repeat("x", 1000) + `\u0007"},"agent":{"id":"001","name":"a\nb"}}`
	a, err = ParseAlert([]byte(long))
	if err != nil || len(a.Description) != 200 || strings.ContainsAny(a.AgentName, "\n") {
		t.Errorf("clipping/control characters: %v %+v", err, a)
	}
}

func TestNothingIsStoredUntilTheOwnerApproves(t *testing.T) {
	e := newEnv(t)
	out := handleAll(t, e)
	for id, o := range out {
		if id == "1796033940.100005" {
			if o != Manager {
				t.Errorf("manager alert: %s", o)
			}
			continue
		}
		if o != Unapproved {
			t.Errorf("%s: %s, want dropped-unapproved", id, o)
		}
	}
	if evs, _ := e.s.DB.Events("", 10); len(evs) != 0 {
		t.Fatalf("events stored for unapproved agents: %v", evs)
	}
	ag, _ := e.s.Agents()
	if len(ag) != 2 || ag[0].Health != HealthPending || ag[1].Health != HealthPending {
		t.Fatalf("both agents should be pending: %+v", ag)
	}
	if n, _ := e.s.DB.Counters(); n["dropped-unapproved"] != 4 || n["ignored-manager"] != 1 {
		t.Errorf("counters: %v", n)
	}
}

func TestApprovalMapsEventsToTheRightDevice(t *testing.T) {
	e := newEnv(t)
	handleAll(t, e)
	if err := e.s.Approve("001", macLan2, "", "owner said yes"); err == nil {
		t.Error("approval without an approver accepted")
	}
	if err := e.s.Approve("001", macLan2, "rashid", ""); err == nil {
		t.Error("approval without a consent note accepted")
	}
	if err := e.s.Approve("001", "aa:aa:aa:aa:aa:aa", "rashid", "ok"); err == nil || !strings.Contains(err.Error(), "inventory") {
		t.Errorf("unknown device: %v", err)
	}
	if err := e.s.Approve("777", macLan2, "rashid", "ok"); err == nil {
		t.Error("never-seen agent approved")
	}
	if err := e.s.Approve("001", macLan2, "rashid", "device owner agreed on 2026-11-27"); err != nil {
		t.Fatal(err)
	}
	out := handleAll(t, e)
	if out["1796033730.100001"] != Stored || out["1796033762.100002"] != Stored {
		t.Fatalf("FIM events should be stored: %v", out)
	}
	if out["1796033830.100003"] != Filtered {
		t.Errorf("a sudo alert is outside the configured groups: %v", out["1796033830.100003"])
	}
	if out["1796033880.100004"] != Unapproved {
		t.Errorf("the other agent is still unapproved: %v", out["1796033880.100004"])
	}
	evs, err := e.s.Events("", "", 10)
	if err != nil || len(evs) != 2 {
		t.Fatalf("%v %v", evs, err)
	}
	for _, ev := range evs {
		if ev.Device == nil || ev.Device.MAC != macLan2 || ev.Device.IP != "10.99.1.12" || ev.Device.Name != "Rashid laptop" || ev.AgentName != "lan2-test" {
			t.Errorf("event not tied to the right device: %+v", ev)
		}
	}
	if by, _ := e.s.Events("10.99.1.13", "", 10); len(by) != 0 {
		t.Error("the TV's filter returned the laptop's events")
	}
	if by, _ := e.s.Events("10.99.1.12", "", 10); len(by) != 2 {
		t.Error("device filter by IP")
	}
	if by, _ := e.s.Events(strings.ToUpper(macLan2), "", 10); len(by) != 2 {
		t.Error("device filter by MAC")
	}
	// Replays are duplicates, not new events.
	if again := handleAll(t, e); again["1796033730.100001"] != Duplicate {
		t.Errorf("replay: %v", again)
	}
	if n, _ := e.s.DB.Events("", 10); len(n) != 2 {
		t.Error("replay stored twice")
	}
}

func TestIdentityChangeAndRevoke(t *testing.T) {
	e := newEnv(t)
	handleAll(t, e)
	e.s.Approve("001", macLan2, "rashid", "ok")
	// Agent id 001 is later re-enrolled by a different machine.
	a, _ := ParseAlert(alertLines(t)[1])
	a.AgentName = "somebody-else"
	a.ID = "new.1"
	if o, _ := e.s.Handle(a, "t"); o != Identity {
		t.Fatalf("a renamed agent kept its approval: %s", o)
	}
	if err := e.s.Revoke("001", "rashid", ""); err == nil {
		t.Error("revoke without a reason accepted")
	}
	if err := e.s.Revoke("001", "rashid", "device sold"); err != nil {
		t.Fatal(err)
	}
	b, _ := ParseAlert(alertLines(t)[0])
	b.ID = "new.2"
	if o, _ := e.s.Handle(b, "t"); o != Revoked {
		t.Fatalf("revoked agent: %s", o)
	}
	if ag, _ := e.s.Agents(); ag[0].Health != HealthRevoked {
		t.Errorf("health %s", ag[0].Health)
	}
	log, _ := e.s.DB.AuditLog(20)
	var ev []string
	for _, l := range log {
		ev = append(ev, l.Event)
	}
	for _, want := range []string{"agent-pending", "agent-approved", "agent-identity-changed", "agent-revoked"} {
		if !strings.Contains(strings.Join(ev, ","), want) {
			t.Errorf("audit lacks %s: %v", want, ev)
		}
	}
	if err := e.s.Approve("001", macLan3, "rashid", "re-approved after reinstall"); err != nil {
		t.Fatal(err)
	}
	if o, _ := e.s.Handle(b, "t"); o != Filtered && o != Stored && o != Duplicate {
		t.Errorf("re-approval should restore ingestion, got %s", o)
	}
}

func TestHealthAndStale(t *testing.T) {
	e := newEnv(t)
	handleAll(t, e)
	e.s.Approve("001", macLan2, "rashid", "ok")
	health := func() string { ag, _ := e.s.Agents(); return ag[0].Health }
	if got := health(); got != HealthUnknown {
		t.Errorf("approved agent with no contact: %s", got)
	}
	handleAll(t, e) // stores events, last_event = 10:16:02, clock 10:20 -> active
	if got := health(); got != HealthActive {
		t.Errorf("recent event: %s", got)
	}
	e.clock = e.clock.Add(30 * time.Minute)
	if got := health(); got != HealthStale {
		t.Errorf("silent for 30 minutes: %s", got)
	}
	api := APIInfo{ID: "001", Name: "lan2-test", IP: "10.99.1.12", Status: "active", LastKeepAlive: e.clock.Add(-30 * time.Second)}
	e.s.DB.SetAPI(e.clock, api)
	if got := health(); got != HealthActive {
		t.Errorf("fresh keepalive from the manager: %s", got)
	}
	api.Status = "disconnected"
	e.s.DB.SetAPI(e.clock, api)
	if got := health(); got != HealthDisconnect {
		t.Errorf("disconnected: %s", got)
	}
	api.Status = "never_connected"
	e.s.DB.SetAPI(e.clock, api)
	if got := health(); got != HealthNever {
		t.Errorf("never connected: %s", got)
	}
}

func TestFileIngestOffsetsPartialLinesAndTruncation(t *testing.T) {
	e := newEnv(t)
	handleAll(t, e)
	now := e.clock
	e.clock = time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC) // approved before the sample alerts happened
	e.s.Approve("001", macLan2, "rashid", "ok")
	e.clock = now
	e.s.DB.db.Exec(`DELETE FROM events`)
	lines := alertLines(t)
	path := filepath.Join(t.TempDir(), "alerts.json")
	write := func(data string, flag int) {
		f, _ := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|flag, 0o600)
		f.WriteString(data)
		f.Close()
	}
	write(string(lines[0])+"\n"+string(lines[1][:40]), os.O_TRUNC) // second line incomplete
	st, n, err := e.s.IngestFile(ctx, path)
	if err != nil || st != 1 || n != 1 {
		t.Fatalf("first pass: stored=%d lines=%d %v", st, n, err)
	}
	write(string(lines[1][40:])+"\ngarbage line\n", os.O_APPEND)
	st, n, err = e.s.IngestFile(ctx, path)
	if err != nil || st != 1 || n != 2 {
		t.Fatalf("second pass: stored=%d lines=%d %v", st, n, err)
	}
	if c, _ := e.s.DB.Counters(); c["malformed"] != 1 {
		t.Errorf("garbage not counted: %v", c)
	}
	if st, _, _ := e.s.IngestFile(ctx, path); st != 0 {
		t.Error("lines read twice")
	}
	write(string(lines[0])+"\n", os.O_TRUNC) // log rotated: restart from the top, duplicates ignored
	if st, n, err := e.s.IngestFile(ctx, path); err != nil || st != 0 || n != 1 {
		t.Errorf("after truncation: %d %d %v", st, n, err)
	}
	if evs, _ := e.s.DB.Events("", 10); len(evs) != 2 {
		t.Errorf("%d events", len(evs))
	}
}

func receiver(e *env) (*httptest.Server, []byte) {
	secret := []byte(strings.Repeat("test-secret-", 3))
	return httptest.NewServer((&Receiver{Svc: e.s, Secret: secret}).Handler()), secret
}

func post(t *testing.T, url string, body []byte, hdr map[string]string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", url+"/v1/wazuh/alert", bytes.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b bytes.Buffer
	b.ReadFrom(resp.Body)
	return resp.StatusCode, b.String()
}

func TestWebhookAuthentication(t *testing.T) {
	e := newEnv(t)
	handleAll(t, e)
	e.s.Approve("001", macLan2, "rashid", "ok")
	e.s.DB.db.Exec(`DELETE FROM events`)
	srv, secret := receiver(e)
	defer srv.Close()
	body := alertLines(t)[0]
	ts := strconv.FormatInt(e.clock.Unix(), 10)
	good := map[string]string{HeaderTimestamp: ts, HeaderSignature: Sign(secret, ts, body)}
	if c, _ := post(t, srv.URL, body, nil); c != 401 {
		t.Errorf("unsigned: %d", c)
	}
	if c, _ := post(t, srv.URL, body, map[string]string{HeaderTimestamp: ts, HeaderSignature: "sha256=00"}); c != 401 {
		t.Errorf("bad signature: %d", c)
	}
	if c, _ := post(t, srv.URL, body, map[string]string{HeaderTimestamp: ts, HeaderSignature: Sign([]byte("other secret"), ts, body)}); c != 401 {
		t.Errorf("wrong secret: %d", c)
	}
	// A valid signature over a different body does not authorise this one.
	if c, _ := post(t, srv.URL, []byte("{}"), good); c != 401 {
		t.Errorf("signature reused on another body: %d", c)
	}
	old := strconv.FormatInt(e.clock.Add(-time.Hour).Unix(), 10)
	if c, msg := post(t, srv.URL, body, map[string]string{HeaderTimestamp: old, HeaderSignature: Sign(secret, old, body)}); c != 401 || !strings.Contains(msg, "window") {
		t.Errorf("stale timestamp: %d %s", c, msg)
	}
	if evs, _ := e.s.DB.Events("", 5); len(evs) != 0 {
		t.Fatal("something was stored before authentication passed")
	}
	if c, msg := post(t, srv.URL, body, good); c != 200 || !strings.Contains(msg, `"stored"`) {
		t.Errorf("valid: %d %s", c, msg)
	}
	if c, msg := post(t, srv.URL, body, good); c != 200 || !strings.Contains(msg, "duplicate") {
		t.Errorf("replay: %d %s", c, msg)
	}
	junk := []byte("not json")
	if c, _ := post(t, srv.URL, junk, map[string]string{HeaderTimestamp: ts, HeaderSignature: Sign(secret, ts, junk)}); c != 400 {
		t.Errorf("authenticated junk: %d", c)
	}
	big := bytes.Repeat([]byte("a"), 70000)
	if c, _ := post(t, srv.URL, big, map[string]string{HeaderTimestamp: ts, HeaderSignature: Sign(secret, ts, big)}); c != 413 {
		t.Errorf("oversize: %d", c)
	}
	if c, _ := post(t, srv.URL, body, map[string]string{HeaderTimestamp: "abc", HeaderSignature: "x"}); c != 401 {
		t.Errorf("bad timestamp: %d", c)
	}
	if n, _ := e.s.DB.Counters(); n["webhook-rejected"] < 5 {
		t.Errorf("rejections not counted: %v", n)
	}
}

func TestConfigRules(t *testing.T) {
	if err := testConfig().Validate(); err != nil {
		t.Fatal(err)
	}
	mut := map[string]func(*Config){
		"version":           func(c *Config) { c.Version = 3 },
		"relative secret":   func(c *Config) { c.SecretFile = "secret" },
		"lan listen no tls": func(c *Config) { c.Listen = "10.99.1.1:8098" },
		"every interface":   func(c *Config) { c.Listen = "0.0.0.0:8098" },
		"hostname":          func(c *Config) { c.Listen = "localhost:8098" },
		"half tls":          func(c *Config) { c.TLSCert = "/c.pem" },
		"skew":              func(c *Config) { c.MaxSkewSeconds = 0 },
		"body":              func(c *Config) { c.MaxBodyBytes = 10 },
		"level":             func(c *Config) { c.MinLevel = 99 },
		"stale":             func(c *Config) { c.StaleAfterSeconds = 5 },
		"api http":          func(c *Config) { c.API = &API{URL: "http://m:55000", CredsFile: "/c", CAFile: "/ca", PollSeconds: 60} },
		"api no ca":         func(c *Config) { c.API = &API{URL: "https://m:55000", CredsFile: "/c", PollSeconds: 60} },
		"api poll":          func(c *Config) { c.API = &API{URL: "https://m:55000", CredsFile: "/c", CAFile: "/ca", PollSeconds: 1} },
	}
	for name, f := range mut {
		c := testConfig()
		f(c)
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	c := testConfig()
	c.Listen = "127.0.0.1:8098"
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
	c.Listen, c.TLSCert, c.TLSKey = "10.99.1.1:8098", "/c.pem", "/k.pem"
	if err := c.Validate(); err != nil {
		t.Errorf("LAN listener with TLS: %v", err)
	}
	// There is no way to configure active response: the key is unknown.
	p := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(p, []byte(`{"version":1,"secret_file":"/s","max_skew_seconds":300,"max_body_bytes":65536,"min_level":3,"stale_after_seconds":600,"retention_days":90,"active_response":true}`), 0o600)
	if _, err := LoadConfig(p); err == nil || !strings.Contains(err.Error(), "active_response") {
		t.Errorf("active_response must not be a recognised setting: %v", err)
	}
}

// fakeManager is a TLS server that behaves like the parts of the Wazuh API the
// adapter uses, and records every request.
func fakeManager(t *testing.T) (*httptest.Server, *API, *[]string) {
	t.Helper()
	var seen []string
	mux := http.NewServeMux()
	mux.HandleFunc("/security/user/authenticate", func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		u, p, _ := r.BasicAuth()
		if r.Method != "POST" || u != "netshield-ro" || p != "s3cret" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte("token-abc"))
	})
	mux.HandleFunc("/agents", func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer token-abc" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte(`{"data":{"affected_items":[
		 {"id":"000","name":"mgr","ip":"127.0.0.1","status":"active"},
		 {"id":"001","name":"lan2-test","ip":"10.99.1.12","status":"active","lastKeepAlive":"2026-11-27T10:19:30+00:00","version":"Wazuh v4.14.11","os":{"name":"Ubuntu","version":"24.04"}},
		 {"id":"003","name":"new-pc","ip":"any","status":"never_connected"},
		 {"id":"../x","name":"evil","status":"active"}]}}`))
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644)
	credPath := filepath.Join(dir, "creds.json")
	os.WriteFile(credPath, []byte(`{"user":"netshield-ro","password":"s3cret"}`), 0o600)
	return srv, &API{URL: srv.URL, CredsFile: credPath, CAFile: caPath, PollSeconds: 60, ServerName: "example.com"}, &seen
}

func TestManagerAPIReadOnlyAndVerified(t *testing.T) {
	srv, cfg, seen := fakeManager(t)
	_ = srv
	api, err := NewManagerAPI(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t)
	n, err := e.s.SyncAPI(ctx, api)
	if err != nil || n != 3 {
		t.Fatalf("sync: n=%d %v", n, err)
	}
	ag, _ := e.s.Agents()
	if len(ag) != 2 || ag[0].ID != "001" || ag[0].OS != "Ubuntu 24.04" || ag[0].Health != HealthPending || ag[1].ID != "003" || ag[1].IP != "" {
		t.Fatalf("%+v", ag)
	}
	if strings.Join(*seen, ",") != "POST /security/user/authenticate,GET /agents" {
		t.Errorf("requests made: %v", *seen)
	}
	// Anything that is not a read is refused before it leaves the process.
	for _, m := range []string{"PUT", "DELETE", "POST", "PATCH"} {
		req, _ := http.NewRequest(m, cfg.URL+"/active-response", nil)
		if _, err := api.client.Do(req); err == nil || !strings.Contains(err.Error(), "only reads") {
			t.Errorf("%s /active-response was not refused: %v", m, err)
		}
	}
	req, _ := http.NewRequest("PUT", cfg.URL+"/agents/001/restart", nil)
	if _, err := api.client.Do(req); err == nil {
		t.Error("agent restart was not refused")
	}
	req, _ = http.NewRequest("GET", cfg.URL+"/agents/001/key", nil)
	if _, err := api.client.Do(req); err == nil {
		t.Error("reading an agent key was not refused")
	}
	for _, r := range *seen {
		if strings.Contains(r, "active-response") || strings.HasPrefix(r, "PUT") {
			t.Errorf("forbidden request reached the server: %s", r)
		}
	}
	// A certificate that is not the pinned one is refused.
	other := httptest.NewUnstartedServer(http.NotFoundHandler())
	other.TLS = &tls.Config{Certificates: []tls.Certificate{freshCert(t)}}
	other.StartTLS()
	defer other.Close()
	bad := *cfg
	bad.URL = other.URL
	api2, _ := NewManagerAPI(&bad)
	if _, err := api2.Agents(ctx); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("an unpinned certificate was accepted: %v", err)
	}
}

func TestCredentialsAreProtected(t *testing.T) {
	_, cfg, _ := fakeManager(t)
	os.Chmod(cfg.CredsFile, 0o644)
	if _, err := NewManagerAPI(cfg); err == nil || !strings.Contains(err.Error(), "readable by others") {
		t.Errorf("world-readable credentials accepted: %v", err)
	}
	os.Chmod(cfg.CredsFile, 0o600)
	os.WriteFile(cfg.CredsFile, []byte(`{"user":"x"}`), 0o600)
	if _, err := NewManagerAPI(cfg); err == nil {
		t.Error("incomplete credentials accepted")
	}
	os.WriteFile(cfg.CAFile, []byte("not a cert"), 0o644)
	os.WriteFile(cfg.CredsFile, []byte(`{"user":"a","password":"b"}`), 0o600)
	if _, err := NewManagerAPI(cfg); err == nil {
		t.Error("a CA file with no certificate accepted")
	}
}

func TestPruneKeepsRecentEvents(t *testing.T) {
	e := newEnv(t)
	handleAll(t, e)
	e.s.Approve("001", macLan2, "rashid", "ok")
	handleAll(t, e)
	e.clock = e.clock.AddDate(0, 0, 100)
	if n, err := e.s.DB.Prune(e.clock, 90); err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
}

func TestStoredEventsHaveNoRawLog(t *testing.T) {
	e := newEnv(t)
	handleAll(t, e)
	e.s.Approve("001", macLan2, "rashid", "ok")
	handleAll(t, e)
	var cols []string
	rows, _ := e.s.DB.db.Query(`SELECT name FROM pragma_table_info('events')`)
	for rows.Next() {
		var n string
		rows.Scan(&n)
		cols = append(cols, n)
	}
	rows.Close()
	for _, c := range cols {
		if strings.Contains(c, "log") || c == "data" || c == "raw" {
			t.Errorf("events table has a raw-content column %q", c)
		}
	}
	var dump string
	e.s.DB.db.QueryRow(`SELECT group_concat(description || path, ' ') FROM events`).Scan(&dump)
	if strings.Contains(dump, "Mode: realtime") || strings.Contains(dump, "Changed attributes") {
		t.Error("raw log text stored")
	}
}

// freshCert makes a self-signed certificate unrelated to httptest's built-in one.
func freshCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "other"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"example.com"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestWazuhIntegrationScriptInteroperates(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	e := newEnv(t)
	handleAll(t, e)
	e.s.Approve("001", macLan2, "rashid", "ok")
	e.s.DB.db.Exec(`DELETE FROM events`)
	secret := strings.Repeat("test-secret-", 3)
	e.s.Now = nil // the script signs with the real clock
	srv := httptest.NewServer((&Receiver{Svc: e.s, Secret: []byte(secret)}).Handler())
	defer srv.Close()
	hook := srv.URL + "/v1/wazuh/alert"
	alert := filepath.Join(t.TempDir(), "alert.json")
	os.WriteFile(alert, alertLines(t)[0], 0o600)
	script := "../../integrations/wazuh/custom-netshield.py"
	run := func(args ...string) error { return exec.Command(py, append([]string{"-I", script}, args...)...).Run() }
	if err := run(alert, secret, hook); err != nil {
		t.Fatalf("a correctly signed alert was refused: %v", err)
	}
	if evs, _ := e.s.DB.Events("", 5); len(evs) != 1 {
		t.Fatalf("the alert did not arrive: %v", evs)
	}
	if err := run(alert, strings.Repeat("other-secret-", 3), hook); err == nil {
		t.Error("a wrong secret was accepted")
	}
	if err := run(alert, "short", hook); err == nil {
		t.Error("a short secret was accepted")
	}
	if err := run(alert, secret, "http://203.0.113.9:8098/v1/wazuh/alert"); err == nil {
		t.Error("plain http to a non-loopback address was not refused")
	}
	if err := run(alert, secret, "ftp://127.0.0.1/x"); err == nil {
		t.Error("a non-http scheme was accepted")
	}
	if err := run(alert); err == nil {
		t.Error("missing arguments accepted")
	}
}

// The receiver and the CLI are separate processes writing one database. A
// write that meets a lock must wait, not fail: Wazuh does not retry a webhook
// that got an error, so a failed write is a lost alert.
func TestConcurrentProcessesDoNotLoseWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.db")
	a, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	now := time.Now()
	errs := make(chan error, 2)
	for _, db := range []*DB{a, b} {
		go func(db *DB) {
			for i := 0; i < 300; i++ {
				if err := db.Audit(now, "w", "e", "001", i); err != nil {
					errs <- err
					return
				}
			}
			errs <- nil
		}(db)
	}
	for i := 0; i < 2; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("a write failed while another process held the lock: %v", err)
		}
	}
	if log, _ := a.AuditLog(1000); len(log) != 600 {
		t.Errorf("%d audit rows, want 600", len(log))
	}
}

func TestBackfillDoesNotStoreWhatPredatesConsent(t *testing.T) {
	e := newEnv(t)
	handleAll(t, e) // agents seen, nothing approved
	e.clock = time.Date(2026, 11, 27, 10, 16, 30, 0, time.UTC)
	if err := e.s.Approve("001", macLan2, "rashid", "ok"); err != nil {
		t.Fatal(err)
	}
	// alerts-sample.json: the first is at 10:15:30 (before approval), the second at 10:16:02 (before),
	// so write one later alert as well.
	lines := alertLines(t)
	later := bytes.Replace(lines[1], []byte("10:16:02.456"), []byte("10:17:02.456"), 1)
	later = bytes.Replace(later, []byte("1796033762.100002"), []byte("1796033762.100099"), 1)
	path := filepath.Join(t.TempDir(), "alerts.json")
	os.WriteFile(path, append(append(append(lines[0], '\n'), lines[1]...), append([]byte("\n"), append(later, '\n')...)...), 0o600)
	st, n, err := e.s.IngestFile(ctx, path)
	if err != nil || n != 3 || st != 1 {
		t.Fatalf("stored=%d lines=%d err=%v: only the alert after consent may be stored", st, n, err)
	}
	if c, _ := e.s.DB.Counters(); c["dropped-before-approval"] != 2 {
		t.Errorf("counters: %v", c)
	}
	// The live webhook path is real time: an alert is judged at receipt.
	a, _ := ParseAlert(lines[0])
	a.ID = "live.1"
	if o, _ := e.s.Handle(a, "webhook"); o != Stored {
		t.Errorf("a live alert after approval: %s", o)
	}
}

// Alerts captured from a real Wazuh 4.14.11 manager during
// tests/lab/test_endpoint.sh (a controlled change to /monitored/report.txt).
func TestRealWazuhAlertsParse(t *testing.T) {
	b, err := os.ReadFile("../../testdata/endpoint/real-wazuh-4.14.11-alerts.json")
	if err != nil {
		t.Fatal(err)
	}
	var events []string
	for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		a, err := ParseAlert(l)
		if err != nil {
			t.Fatalf("a real alert did not parse: %v\n%s", err, l)
		}
		if a.AgentID != "001" || a.AgentName != "lan2-test" || a.Path != "/monitored/report.txt" || a.Level < 3 || !a.hasGroup([]string{"syscheck"}) || a.Time.IsZero() {
			t.Errorf("%+v", a)
		}
		events = append(events, a.FIMEvent)
		if a.FIMEvent != "deleted" && (len(a.SHA256) != 64 && a.FIMEvent == "modified") {
			t.Errorf("modified alert without a SHA-256: %+v", a)
		}
	}
	if strings.Join(events, ",") != "added,modified,deleted" {
		t.Errorf("events = %v, want the controlled added, modified, deleted", events)
	}
}
