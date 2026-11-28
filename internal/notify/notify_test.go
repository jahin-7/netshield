package notify

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fake struct {
	mu   sync.Mutex
	sent []Message
	fail error
}

func (f *fake) Send(_ context.Context, m Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	f.sent = append(f.sent, m)
	return nil
}

func (f *fake) n() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.sent) }

func cfg() *Config {
	return &Config{Version: 1, Enabled: true, NTFY: NTFY{URL: "http://127.0.0.1:9", Topic: "abcdefgh12"}, MinLevel: "medium",
		QuietStart: "23:00", QuietEnd: "07:00", Timezone: "Asia/Dhaka", CriticalBypassQuiet: true, CooldownMinutes: 30, MaxPerHour: 3,
		DashboardURL: "https://netshield.tail1234.ts.net", RetentionDays: 90}
}

type rig struct {
	e   *Engine
	f   *fake
	now time.Time
}

func newRig(t *testing.T) *rig {
	t.Helper()
	db, err := OpenDB(filepath.Join(t.TempDir(), "n.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	dhaka, err := time.LoadLocation("Asia/Dhaka")
	if err != nil {
		t.Skip("tzdata missing")
	}
	r := &rig{f: &fake{}, now: time.Date(2027, 1, 15, 12, 0, 0, 0, dhaka).UTC()}
	r.e = &Engine{DB: db, N: r.f, Cfg: cfg(), Now: func() time.Time { return r.now }}
	return r
}

func alert(ref, key, sev string) Alert {
	return Alert{Ref: ref, Key: key, Severity: sev, Source: "test", Title: "A high-severity finding needs review."}
}

func (r *rig) submit(t *testing.T, a Alert) string {
	t.Helper()
	s, err := r.e.Submit(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSendDedupAndThreshold(t *testing.T) {
	r := newRig(t)
	if s := r.submit(t, alert("f:1", "k1", "high")); s != Sent {
		t.Fatalf("got %s", s)
	}
	if s := r.submit(t, alert("f:1", "k1", "high")); s != "duplicate" {
		t.Fatalf("same event twice: %s", s)
	}
	if r.f.n() != 1 {
		t.Fatalf("sent %d", r.f.n())
	}
	if s := r.submit(t, alert("f:2", "k2", "low")); s != BelowThreshold || r.f.n() != 1 {
		t.Fatalf("low alert: %s sent=%d", s, r.f.n())
	}
	if _, err := r.e.Submit(context.Background(), alert("f:3", "k", "urgent")); err == nil {
		t.Fatal("unknown severity accepted")
	}
	in, _ := r.e.DB.Inbox(10)
	if len(in) != 2 {
		t.Fatalf("inbox %d (below-threshold alerts must still be listed)", len(in))
	}
}

func TestMessagesCarryNoNetworkData(t *testing.T) {
	r := newRig(t)
	a := alert("f:1", "k1", "high")
	a.Title = "A high-severity finding needs review."
	r.submit(t, a)
	m := r.f.sent[0]
	all := m.Title + m.Body + m.Click
	for _, bad := range []string{"10.", "evil", "laptop", ":"} {
		if strings.Contains(strings.TrimPrefix(all, "NetShield:"), bad) && bad != ":" {
			t.Errorf("message mentions %q: %q", bad, all)
		}
	}
	if m.Click != "https://netshield.tail1234.ts.net" || !strings.Contains(m.Body, "Open the dashboard") {
		t.Errorf("message %+v", m)
	}
}

func TestCooldownAndRateLimit(t *testing.T) {
	r := newRig(t)
	r.submit(t, alert("a:1", "same", "high"))
	r.now = r.now.Add(10 * time.Minute)
	if s := r.submit(t, alert("a:2", "same", "high")); s != SuppressedCooldown {
		t.Fatalf("within cooldown: %s", s)
	}
	r.now = r.now.Add(25 * time.Minute)
	if s := r.submit(t, alert("a:3", "same", "high")); s != Sent {
		t.Fatalf("after cooldown: %s", s)
	}
	r.submit(t, alert("b:1", "kb", "high")) // third push in the hour window
	if s := r.submit(t, alert("c:1", "kc", "high")); s != SuppressedRate {
		t.Fatalf("over the hourly limit: %s", s)
	}
	if r.f.n() != 3 {
		t.Fatalf("sent %d", r.f.n())
	}
}

func TestQuietHoursHoldThenOneDigest(t *testing.T) {
	r := newRig(t)
	dhaka, _ := time.LoadLocation("Asia/Dhaka")
	r.now = time.Date(2027, 1, 15, 23, 30, 0, 0, dhaka).UTC()
	if s := r.submit(t, alert("q:1", "k1", "high")); s != Held {
		t.Fatalf("high alert in quiet hours: %s", s)
	}
	r.submit(t, alert("q:2", "k2", "medium"))
	if s := r.submit(t, alert("q:3", "k3", "critical")); s != Sent {
		t.Fatalf("critical must bypass quiet hours: %s", s)
	}
	if err := r.e.Flush(context.Background()); err != nil || r.f.n() != 1 {
		t.Fatalf("flush during quiet hours sent %d (%v)", r.f.n(), err)
	}
	r.now = time.Date(2027, 1, 16, 7, 5, 0, 0, dhaka).UTC()
	if err := r.e.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.f.n() != 2 || !strings.Contains(r.f.sent[1].Body, "2 alert(s) were held") || r.f.sent[1].Severity != "high" {
		t.Fatalf("digest: %+v", r.f.sent)
	}
	if err := r.e.Flush(context.Background()); err != nil || r.f.n() != 2 {
		t.Fatalf("digest sent twice: %d (%v)", r.f.n(), err)
	}
}

func TestFailedPushIsVisibleAndRetriedThenGivesUp(t *testing.T) {
	r := newRig(t)
	r.f.fail = errors.New("ntfy answered 503")
	if s := r.submit(t, alert("x:1", "k", "high")); s != Failed {
		t.Fatalf("got %s", s)
	}
	in, _ := r.e.DB.Inbox(5)
	if in[0].Status != Failed || in[0].Error != "ntfy answered 503" || in[0].Attempts != 1 {
		t.Fatalf("inbox %+v", in[0])
	}
	for i := 0; i < 5; i++ {
		r.e.Flush(context.Background())
	}
	in, _ = r.e.DB.Inbox(5)
	if in[0].Attempts != maxAttempts || in[0].Status != Failed {
		t.Fatalf("after retries %+v", in[0])
	}
	r.f.fail = nil
	r.e.Flush(context.Background())
	if r.f.n() != 0 {
		t.Fatal("a given-up push was retried again")
	}
}

func TestFailedPushRecoversWhenServerReturns(t *testing.T) {
	r := newRig(t)
	r.f.fail = errors.New("down")
	r.submit(t, alert("x:1", "k", "high"))
	r.f.fail = nil
	r.e.Flush(context.Background())
	in, _ := r.e.DB.Inbox(5)
	if in[0].Status != Sent || in[0].Attempts != 2 || r.f.n() != 1 {
		t.Fatalf("%+v sent=%d", in[0], r.f.n())
	}
}

func TestDisabledRecordsButNeverSends(t *testing.T) {
	r := newRig(t)
	r.e.Cfg.Enabled = false
	if s := r.submit(t, alert("d:1", "k", "critical")); s != Disabled || r.f.n() != 0 {
		t.Fatalf("%s sent=%d", s, r.f.n())
	}
	if err := r.e.SendTest(context.Background()); err == nil {
		t.Fatal("test push went out while disabled")
	}
}

func TestRetentionPrune(t *testing.T) {
	r := newRig(t)
	r.submit(t, alert("o:1", "k", "high"))
	r.now = r.now.AddDate(0, 0, 91)
	r.submit(t, alert("o:2", "k2", "high"))
	if err := r.e.DB.Prune(r.now, 90); err != nil {
		t.Fatal(err)
	}
	if in, _ := r.e.DB.Inbox(10); len(in) != 1 || in[0].Ref != "o:2" {
		t.Fatalf("%+v", in)
	}
}

func TestConfigValidation(t *testing.T) {
	good := cfg()
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*Config){
		"public http":       func(c *Config) { c.NTFY.URL = "http://ntfy.example.com" },
		"credentials":       func(c *Config) { c.NTFY.URL = "https://user:pw@ntfy.example.com" },
		"path in url":       func(c *Config) { c.NTFY.URL = "https://ntfy.example.com/topic" },
		"weak topic":        func(c *Config) { c.NTFY.Topic = "alerts" },
		"topic with slash":  func(c *Config) { c.NTFY.Topic = "abcdefgh/../x" },
		"relative token":    func(c *Config) { c.NTFY.TokenFile = "token" },
		"bad level":         func(c *Config) { c.MinLevel = "loud" },
		"bad clock":         func(c *Config) { c.QuietStart = "25:00" },
		"bad tz":            func(c *Config) { c.Timezone = "Mars/Base" },
		"no cooldown":       func(c *Config) { c.CooldownMinutes = 0 },
		"dashboard js link": func(c *Config) { c.DashboardURL = "javascript:alert(1)" },
	}
	for name, mut := range bad {
		c := cfg()
		mut(c)
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for _, ok := range []string{"https://ntfy.example.com", "http://127.0.0.1:2586", "http://100.101.102.103", "http://box.tail1234.ts.net"} {
		c := cfg()
		c.NTFY.URL = ok
		if err := c.Validate(); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	off := cfg()
	off.Enabled, off.NTFY = false, NTFY{}
	if err := off.Validate(); err != nil {
		t.Errorf("a disabled config needs no server: %v", err)
	}
}

func TestQuietWindowAcrossMidnightAndEmpty(t *testing.T) {
	c := cfg()
	dhaka := c.Loc()
	at := func(h, m int) time.Time { return time.Date(2027, 1, 15, h, m, 0, 0, dhaka) }
	for _, tc := range []struct {
		h, m int
		want bool
	}{{22, 59, false}, {23, 0, true}, {3, 0, true}, {6, 59, true}, {7, 0, false}, {12, 0, false}} {
		if got := c.Quiet(at(tc.h, tc.m)); got != tc.want {
			t.Errorf("%02d:%02d quiet=%v", tc.h, tc.m, got)
		}
	}
	c.QuietStart, c.QuietEnd = "00:00", "00:00"
	if c.Quiet(at(3, 0)) {
		t.Error("equal start and end must mean no quiet hours")
	}
}

// ---- the real ntfy adapter, against a local fake server ----

func TestNTFYAdapter(t *testing.T) {
	var got *http.Request
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		b := make([]byte, 512)
		n, _ := r.Body.Read(b)
		body = string(b[:n])
		w.WriteHeader(200)
	}))
	defer srv.Close()
	tok := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tok, []byte("tk_secret_value\n"), 0o600)
	s := NewNTFY(NTFY{URL: srv.URL, Topic: "abcdefgh12", TokenFile: tok})
	err := s.Send(context.Background(), Message{Title: "NetShield: high alert", Body: "Open the dashboard.", Severity: "high", Click: "https://x.ts.net"})
	if err != nil {
		t.Fatal(err)
	}
	if got.URL.Path != "/abcdefgh12" || got.Method != "POST" || got.Header.Get("Authorization") != "Bearer tk_secret_value" ||
		got.Header.Get("Priority") != "4" || got.Header.Get("Click") != "https://x.ts.net" || body != "Open the dashboard." {
		t.Fatalf("request %v %v %q", got.URL, got.Header, body)
	}
}

func TestNTFYAdapterRefusesLooseTokenAndHidesSecrets(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	os.WriteFile(tok, []byte("tk_secret_value"), 0o644)
	s := NewNTFY(NTFY{URL: "http://127.0.0.1:1", Topic: "abcdefgh12", TokenFile: tok})
	if err := s.Send(context.Background(), Message{Body: "x"}); err == nil || !strings.Contains(err.Error(), "mode 600") {
		t.Fatalf("a world-readable token was used: %v", err)
	}
	os.Chmod(tok, 0o600)
	err := s.Send(context.Background(), Message{Body: "x"}) // nothing listens on port 1
	if err == nil {
		t.Fatal("expected a connection error")
	}
	if strings.Contains(err.Error(), "abcdefgh12") || strings.Contains(err.Error(), "tk_secret_value") {
		t.Fatalf("secret leaked in error: %v", err)
	}
}

func TestNTFYAdapterErrorsAndRedirects(t *testing.T) {
	var hits int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "redirect01") {
			http.Redirect(w, r, other.URL, http.StatusFound)
			return
		}
		w.WriteHeader(403)
	}))
	defer srv.Close()
	if err := NewNTFY(NTFY{URL: srv.URL, Topic: "abcdefgh12"}).Send(context.Background(), Message{Body: "x"}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("403: %v", err)
	}
	if err := NewNTFY(NTFY{URL: srv.URL, Topic: "redirect01"}).Send(context.Background(), Message{Body: "x"}); err == nil || hits != 0 {
		t.Fatalf("a redirect was followed or treated as success: err=%v hits=%d", err, hits)
	}
}
