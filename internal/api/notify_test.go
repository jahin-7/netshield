package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jahin-7/netshield/internal/corr"
)

type ntfyServer struct {
	*httptest.Server
	mu   sync.Mutex
	hits []string // "path|title|body"
}

func newNtfyServer(t *testing.T) *ntfyServer {
	s := &ntfyServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.hits = append(s.hits, r.URL.Path+"|"+r.Header.Get("Title")+"|"+string(b))
		s.mu.Unlock()
	}))
	t.Cleanup(s.Close)
	return s
}

func writeNotifyConfig(t *testing.T, r *rig, url string, enabled bool) {
	cfg := fmt.Sprintf(`{"version":1,"enabled":%v,"ntfy":{"url":%q,"topic":"topic-abcdefgh"},"min_level":"high","quiet_start":"00:00","quiet_end":"00:00","timezone":"Asia/Dhaka","critical_bypass_quiet":true,"cooldown_minutes":30,"max_per_hour":10,"dashboard_url":"https://netshield.example.ts.net","retention_days":90}`, enabled, url)
	p := filepath.Join(r.dir, "notify.json")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	r.srv.Backend.NotifyPath = p
}

func seedFinding(t *testing.T, r *rig, id int64, ip string, score int, conf string) {
	if err := os.MkdirAll(filepath.Join(r.dir, "corr"), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := corr.OpenDB(filepath.Join(r.dir, "corr", "corr.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	f := &corr.Finding{AlertID: id, TS: r.now.Unix() - 60, LastTS: r.now.Unix() - 60, DeviceIP: ip, DeviceName: "secret-laptop", SID: 1, Signature: "ET EVIL evil.example", Score: score, Level: "high", Confidence: conf}
	if err := db.SaveFinding(f, r.now); err != nil {
		t.Fatal(err)
	}
}

func TestNotificationsNotConfigured(t *testing.T) {
	r := newRig(t)
	sec := r.user("alice", RoleAdmin, adminPW)
	c := r.login("alice", adminPW, sec)
	if w := r.do(c, "GET", "/api/v1/notifications", nil, nil); w.Code != 404 {
		t.Fatalf("unconfigured: %d %s", w.Code, w.Body)
	}
	if _, err := r.srv.Backend.NotifyRun(context.Background()); err == nil {
		t.Fatal("a worker run without configuration must fail loudly")
	}
}

func TestNotifyRunPushesOnceWithNoNetworkData(t *testing.T) {
	r := newRig(t)
	ntfy := newNtfyServer(t)
	writeNotifyConfig(t, r, ntfy.URL, true)
	seedFinding(t, r, 7, "10.99.1.11", 90, "corroborated")
	seedFinding(t, r, 8, "10.99.1.12", 20, "alert-only") // below the score floor
	n, err := r.srv.Backend.NotifyRun(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("first run: n=%d err=%v", n, err)
	}
	n, err = r.srv.Backend.NotifyRun(context.Background())
	if err != nil || n != 0 {
		t.Fatalf("second run must not repeat: n=%d err=%v", n, err)
	}
	if len(ntfy.hits) != 1 {
		t.Fatalf("pushes: %v", ntfy.hits)
	}
	hit := ntfy.hits[0]
	for _, leak := range []string{"10.99", "secret-laptop", "evil", "ET "} {
		if strings.Contains(hit, leak) {
			t.Errorf("push leaks %q: %s", leak, hit)
		}
	}
	if !strings.HasPrefix(hit, "/topic-abcdefgh|NetShield: critical alert|") {
		t.Errorf("push %q", hit)
	}
}

func TestNotificationsScreenAndTestPush(t *testing.T) {
	r := newRig(t)
	ntfy := newNtfyServer(t)
	writeNotifyConfig(t, r, ntfy.URL, true)
	seedFinding(t, r, 7, "10.99.1.11", 80, "alert-only")
	asec := r.user("alice", RoleAdmin, adminPW)
	vsec := r.user("victor", RoleViewer, viewerPW)
	admin := r.login("alice", adminPW, asec)
	r.now = r.now.Add(time.Minute)
	viewer := r.login("victor", viewerPW, vsec)
	r.srv.Backend.NotifyRun(context.Background())

	w := r.do(viewer, "GET", "/api/v1/notifications", nil, nil)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	body := w.Body.String()
	for _, secret := range []string{"topic-abcdefgh", "secret-laptop", "10.99.1.11"} {
		if strings.Contains(body, secret) {
			t.Errorf("notifications screen shows %q", secret)
		}
	}
	var v NotificationsView
	json.Unmarshal(w.Body.Bytes(), &v)
	if !v.Enabled || len(v.Inbox) != 1 || v.Inbox[0].Status != "sent" || v.Inbox[0].Severity != "high" {
		t.Fatalf("view %+v", v)
	}

	if w := viewer.post("/api/v1/notifications/test", map[string]bool{"confirm": true}); w.Code != 403 {
		t.Fatalf("viewer sent a test push: %d", w.Code)
	}
	if w := admin.post("/api/v1/notifications/test", map[string]bool{}); w.Code != 400 {
		t.Fatalf("unconfirmed test push: %d", w.Code)
	}
	before := len(ntfy.hits)
	if w := admin.post("/api/v1/notifications/test", map[string]bool{"confirm": true}); w.Code != 200 || len(ntfy.hits) != before+1 {
		t.Fatalf("test push: %d %s hits=%d", w.Code, w.Body, len(ntfy.hits))
	}
	log, _ := r.auth.AuditLog(50)
	found := false
	for _, e := range log {
		found = found || e.Event == "notification-test"
	}
	if !found {
		t.Error("test push not audited")
	}
}

func TestNotifyFailureIsShownNotHidden(t *testing.T) {
	r := newRig(t)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer down.Close()
	writeNotifyConfig(t, r, down.URL, true)
	seedFinding(t, r, 7, "10.99.1.11", 80, "alert-only")
	r.srv.Backend.NotifyRun(context.Background())
	v, err := r.srv.Backend.Notifications(10)
	if err != nil || len(v.Inbox) != 1 || v.Inbox[0].Status != "failed" || v.Inbox[0].Error != "ntfy answered 503" {
		t.Fatalf("%+v %v", v, err)
	}
}

func TestDisabledStillFillsInbox(t *testing.T) {
	r := newRig(t)
	writeNotifyConfig(t, r, "http://127.0.0.1:1", false)
	seedFinding(t, r, 7, "10.99.1.11", 80, "alert-only")
	if _, err := r.srv.Backend.NotifyRun(context.Background()); err != nil {
		t.Fatal(err)
	}
	v, _ := r.srv.Backend.Notifications(10)
	if v.Enabled || len(v.Inbox) != 1 || v.Inbox[0].Status != "disabled" {
		t.Fatalf("%+v", v)
	}
}
