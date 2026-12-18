package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jahin-7/netshield/internal/devices"
)

func TestTOTPRFC6238Vectors(t *testing.T) {
	secret := b32.EncodeToString([]byte("1234567890" + "1234567890")) // the RFC 6238 test key
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037"} {
		got, err := totpCode(secret, unix/30)
		if err != nil || got != want {
			t.Errorf("t=%d: got %s (%v), want %s", unix, got, err, want)
		}
	}
}

func TestTOTPWindowAndReplay(t *testing.T) {
	secret, _ := NewTOTPSecret()
	now := time.Unix(1_800_000_000, 0)
	code, _ := totpCode(secret, now.Unix()/30)
	step, ok := VerifyTOTP(secret, code, now, 0)
	if !ok {
		t.Fatal("current code refused")
	}
	if _, ok := VerifyTOTP(secret, code, now, step); ok {
		t.Fatal("a code was accepted twice")
	}
	old, _ := totpCode(secret, now.Unix()/30-1)
	if _, ok := VerifyTOTP(secret, old, now, 0); !ok {
		t.Fatal("one step of drift should be accepted")
	}
	far, _ := totpCode(secret, now.Unix()/30-3)
	if _, ok := VerifyTOTP(secret, far, now, 0); ok {
		t.Fatal("a code from three steps ago was accepted")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := VerifyTOTP(secret, bad, now, 0); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPasswordHashing(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected format %q", h)
	}
	if !VerifyPassword("correct horse battery", h) || VerifyPassword("correct horse batterz", h) {
		t.Fatal("verification wrong")
	}
	h2, _ := HashPassword("correct horse battery")
	if h == h2 {
		t.Fatal("salt is not random")
	}
	for _, bad := range []string{"", "plain", "$argon2id$v=19$m=4000000,t=3,p=2$AAAA$AAAA", "$argon2i$v=19$m=65536,t=3,p=2$AAAA$AAAA"} {
		if VerifyPassword("x", bad) {
			t.Errorf("accepted %q", bad)
		}
	}
	if CheckPassword("alice", "short") == nil || CheckPassword("alice", "alice-is-my-name!") == nil {
		t.Fatal("weak passwords accepted")
	}
	if err := CheckPassword("alice", "a long unrelated phrase"); err != nil {
		t.Fatal(err)
	}
}

type rig struct {
	t    *testing.T
	auth *Auth
	srv  *Server
	h    http.Handler
	now  time.Time
	dir  string
}

const (
	adminPW  = "admin password long"
	viewerPW = "viewer password long"
)

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // as a real state directory is; the permission check flags anything wider
		t.Fatal(err)
	}
	a, err := OpenAuth(filepath.Join(dir, "dashboard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	r := &rig{t: t, auth: a, now: time.Unix(1_800_000_000, 0).UTC(), dir: dir}
	a.Now = func() time.Time { return r.now }
	b := &Backend{StateDir: dir, Now: func() time.Time { return r.now }}
	r.srv = NewServer(a, b, Config{})
	r.h = r.srv.Handler()
	return r
}

// user creates an account and returns its TOTP secret.
func (r *rig) user(name, role, pw string) string {
	r.t.Helper()
	s, err := r.auth.AddUser(name, role, pw)
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

func (r *rig) code(secret string) string {
	c, _ := totpCode(secret, r.now.Unix()/30)
	return c
}

type client struct {
	r      *rig
	cookie *http.Cookie
	csrf   string
}

func (r *rig) do(c *client, method, path string, body any, hdr map[string]string) *httptest.ResponseRecorder {
	var rd *bytes.Reader
	if b, ok := body.([]byte); ok {
		rd = bytes.NewReader(b)
	} else {
		j, _ := json.Marshal(body)
		rd = bytes.NewReader(j)
	}
	req := httptest.NewRequest(method, path, rd)
	req.RemoteAddr = "203.0.113.9:5555"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c != nil && c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.h.ServeHTTP(w, req)
	return w
}

func (r *rig) login(name, pw, secret string) *client {
	r.t.Helper()
	w := r.do(nil, "POST", "/api/v1/auth/login", map[string]string{"name": name, "password": pw, "code": r.code(secret)}, nil)
	if w.Code != 200 {
		r.t.Fatalf("login %s: %d %s", name, w.Code, w.Body)
	}
	var out struct{ CSRF string }
	json.Unmarshal(w.Body.Bytes(), &out)
	c := &client{r: r, csrf: out.CSRF}
	for _, ck := range w.Result().Cookies() {
		if ck.Name == CookieName {
			c.cookie = ck
		}
	}
	if c.cookie == nil {
		r.t.Fatal("no session cookie")
	}
	return c
}

func (c *client) post(path string, body any) *httptest.ResponseRecorder {
	return c.r.do(c, "POST", path, body, map[string]string{"X-CSRF-Token": c.csrf})
}

func TestLoginAndCookieFlags(t *testing.T) {
	r := newRig(t)
	sec := r.user("alice", RoleAdmin, adminPW)
	w := r.do(nil, "POST", "/api/v1/auth/login", map[string]string{"name": "alice", "password": adminPW, "code": r.code(sec)}, nil)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	ck := w.Result().Cookies()[0]
	if !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode || ck.Path != "/" {
		t.Fatalf("cookie flags wrong: %+v", ck)
	}
	if strings.Contains(w.Body.String(), ck.Value) {
		t.Fatal("session token is in the response body")
	}
}

func TestLoginFailuresAreUniform(t *testing.T) {
	r := newRig(t)
	sec := r.user("alice", RoleAdmin, adminPW)
	bodies := map[string]bool{}
	for _, in := range []map[string]string{
		{"name": "nobody", "password": adminPW, "code": r.code(sec)},
		{"name": "alice", "password": "wrong password here", "code": r.code(sec)},
		{"name": "alice", "password": adminPW, "code": "000000"},
	} {
		w := r.do(nil, "POST", "/api/v1/auth/login", in, nil)
		if w.Code != 401 {
			t.Fatalf("%v -> %d", in, w.Code)
		}
		bodies[w.Body.String()] = true
	}
	if len(bodies) != 1 {
		t.Fatalf("failure responses differ, which reveals which factor was wrong: %v", bodies)
	}
}

func TestLockoutAfterRepeatedFailures(t *testing.T) {
	r := newRig(t)
	sec := r.user("alice", RoleAdmin, adminPW)
	for i := 0; i < maxFailures; i++ {
		r.srv.limit = &loginLimiter{hits: map[string][]time.Time{}}
		w := r.do(nil, "POST", "/api/v1/auth/login", map[string]string{"name": "alice", "password": "wrong password here", "code": "000000"}, nil)
		if w.Code != 401 {
			t.Fatalf("attempt %d: %d", i, w.Code)
		}
	}
	r.srv.limit = &loginLimiter{hits: map[string][]time.Time{}}
	w := r.do(nil, "POST", "/api/v1/auth/login", map[string]string{"name": "alice", "password": adminPW, "code": r.code(sec)}, nil)
	if w.Code != 429 {
		t.Fatalf("correct credentials accepted while locked: %d", w.Code)
	}
	r.now = r.now.Add(lockDuration + time.Minute)
	r.login("alice", adminPW, sec)
}

func TestTOTPCodeCannotBeReused(t *testing.T) {
	r := newRig(t)
	sec := r.user("alice", RoleAdmin, adminPW)
	r.login("alice", adminPW, sec)
	w := r.do(nil, "POST", "/api/v1/auth/login", map[string]string{"name": "alice", "password": adminPW, "code": r.code(sec)}, nil)
	if w.Code != 401 {
		t.Fatalf("a used code logged in again: %d", w.Code)
	}
}

func TestLoginRateLimit(t *testing.T) {
	r := newRig(t)
	var last int
	for i := 0; i < 12; i++ {
		last = r.do(nil, "POST", "/api/v1/auth/login", map[string]string{"name": "x", "password": "y", "code": "000000"}, nil).Code
	}
	if last != 429 {
		t.Fatalf("no rate limit after 12 attempts: %d", last)
	}
}

func TestSessionExpiry(t *testing.T) {
	r := newRig(t)
	sec := r.user("alice", RoleAdmin, adminPW)
	c := r.login("alice", adminPW, sec)
	if r.do(c, "GET", "/api/v1/auth/me", nil, nil).Code != 200 {
		t.Fatal("fresh session refused")
	}
	r.now = r.now.Add(r.auth.Idle + time.Minute)
	if r.do(c, "GET", "/api/v1/auth/me", nil, nil).Code != 401 {
		t.Fatal("idle session still valid")
	}
	c = r.login("alice", adminPW, func() string { r.now = r.now.Add(time.Minute); return sec }())
	for i := 0; i < 45; i++ { // activity keeps it alive but not past the absolute limit
		r.now = r.now.Add(20 * time.Minute)
		if r.do(c, "GET", "/api/v1/auth/me", nil, nil).Code != 200 {
			break
		}
	}
	if r.do(c, "GET", "/api/v1/auth/me", nil, nil).Code != 401 {
		t.Fatal("session outlived the absolute limit")
	}
}

func TestUnauthenticatedIsRefusedEverywhere(t *testing.T) {
	r := newRig(t)
	for _, p := range []string{"/api/v1/overview", "/api/v1/devices", "/api/v1/security/alerts", "/api/v1/bandwidth", "/api/v1/dns",
		"/api/v1/firewall", "/api/v1/scanner", "/api/v1/endpoints", "/api/v1/reports", "/api/v1/settings", "/api/v1/audit", "/api/v1/auth/me"} {
		if w := r.do(nil, "GET", p, nil, nil); w.Code != 401 {
			t.Errorf("GET %s -> %d without a session", p, w.Code)
		}
	}
	for _, p := range []string{"/api/v1/devices/aa:bb:cc:dd:ee:ff/name", "/api/v1/firewall/actions", "/api/v1/scanner/upload", "/api/v1/firewall/actions/1/approve"} {
		if w := r.do(nil, "POST", p, map[string]any{}, nil); w.Code != 401 {
			t.Errorf("POST %s -> %d without a session", p, w.Code)
		}
	}
	if w := r.do(nil, "GET", "/api/v1/health", nil, nil); w.Code != 200 || strings.Contains(w.Body.String(), "version") {
		t.Errorf("health: %d %s", w.Code, w.Body)
	}
}

func seedDevice(t *testing.T, r *rig) {
	s, err := devices.Open(filepath.Join(r.dir, "netshield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Observe(r.now, []devices.Observation{{MAC: "aa:bb:cc:dd:ee:01", IP: "10.99.1.11", Hostname: "laptop", Source: "test"}}); err != nil {
		t.Fatal(err)
	}
}

func TestChangeNeedsCSRFRoleAndIsAudited(t *testing.T) {
	r := newRig(t)
	asec := r.user("alice", RoleAdmin, adminPW)
	vsec := r.user("victor", RoleViewer, viewerPW)
	seedDevice(t, r)
	admin := r.login("alice", adminPW, asec)
	r.now = r.now.Add(time.Minute)
	viewer := r.login("victor", viewerPW, vsec)
	const p = "/api/v1/devices/aa:bb:cc:dd:ee:01/name"

	if w := r.do(admin, "POST", p, map[string]string{"name": "Dad"}, nil); w.Code != 403 {
		t.Fatalf("missing CSRF token accepted: %d", w.Code)
	}
	if w := r.do(admin, "POST", p, map[string]string{"name": "Dad"}, map[string]string{"X-CSRF-Token": "wrong"}); w.Code != 403 {
		t.Fatalf("wrong CSRF token accepted: %d", w.Code)
	}
	if w := r.do(admin, "POST", p, map[string]string{"name": "Dad"}, map[string]string{"X-CSRF-Token": admin.csrf, "Origin": "https://evil.example"}); w.Code != 403 {
		t.Fatalf("cross-origin request accepted: %d", w.Code)
	}
	if w := viewer.post(p, map[string]string{"name": "Dad"}); w.Code != 403 {
		t.Fatalf("viewer could change a device: %d", w.Code)
	}
	if w := admin.post(p, map[string]string{"name": "Dad"}); w.Code != 200 {
		t.Fatalf("admin refused: %d %s", w.Code, w.Body)
	}
	devs, _ := r.srv.Backend.Devices()
	if devs[0].DisplayName != "Dad" {
		t.Fatalf("name not stored: %+v", devs[0])
	}
	// The same CSRF header with an Origin that matches the host is accepted (a browser on the dashboard).
	if w := r.do(admin, "POST", p, map[string]string{"name": "Dad 2"}, map[string]string{"X-CSRF-Token": admin.csrf, "Origin": "http://example.com"}); w.Code != 200 {
		t.Fatalf("same-origin request refused: %d %s", w.Code, w.Body)
	}

	log, _ := r.auth.AuditLog(100)
	events := map[string]int{}
	for _, e := range log {
		events[e.Event]++
	}
	for _, want := range []string{"refused-csrf", "refused-forbidden", "device-rename", "login"} {
		if events[want] == 0 {
			t.Errorf("no %q audit record; have %v", want, events)
		}
	}
	for _, e := range log {
		if e.Event == "device-rename" && (e.User != "alice" || e.IP != "203.0.113.9" || !strings.Contains(string(e.Detail), "Dad")) {
			t.Errorf("rename audit lacks actor, address or detail: %+v %s", e, e.Detail)
		}
	}
}

func TestViewerCanReadButNotSeeAdminData(t *testing.T) {
	r := newRig(t)
	vsec := r.user("victor", RoleViewer, viewerPW)
	seedDevice(t, r)
	v := r.login("victor", viewerPW, vsec)
	if w := r.do(v, "GET", "/api/v1/devices", nil, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "laptop") {
		t.Fatalf("viewer cannot read devices: %d", w.Code)
	}
	if w := r.do(v, "GET", "/api/v1/audit", nil, nil); w.Code != 403 {
		t.Fatalf("viewer read the audit log: %d", w.Code)
	}
	w := r.do(v, "GET", "/api/v1/settings", nil, nil)
	if w.Code != 200 || strings.Contains(w.Body.String(), "users") || strings.Contains(w.Body.String(), "totp_secret") || strings.Contains(w.Body.String(), "argon2id$") {
		t.Fatalf("settings leak for a viewer: %s", w.Body)
	}
}

func TestDemotionAndDisableTakeEffectImmediately(t *testing.T) {
	r := newRig(t)
	sec := r.user("alice", RoleAdmin, adminPW)
	seedDevice(t, r)
	c := r.login("alice", adminPW, sec)
	r.auth.db.Exec(`UPDATE users SET role = 'viewer' WHERE name = 'alice'`)
	if w := c.post("/api/v1/devices/aa:bb:cc:dd:ee:01/name", map[string]string{"name": "x"}); w.Code != 403 {
		t.Fatalf("a demoted admin kept admin rights: %d", w.Code)
	}
	r.auth.SetEnabled("alice", false)
	if w := r.do(c, "GET", "/api/v1/auth/me", nil, nil); w.Code != 401 {
		t.Fatalf("a disabled account kept its session: %d", w.Code)
	}
}

func TestLogoutEndsSession(t *testing.T) {
	r := newRig(t)
	sec := r.user("alice", RoleAdmin, adminPW)
	c := r.login("alice", adminPW, sec)
	if w := r.do(c, "POST", "/api/v1/auth/logout", nil, nil); w.Code != 403 {
		t.Fatalf("logout without a CSRF token: %d", w.Code)
	}
	if w := c.post("/api/v1/auth/logout", nil); w.Code != 200 {
		t.Fatalf("logout: %d", w.Code)
	}
	if w := r.do(c, "GET", "/api/v1/auth/me", nil, nil); w.Code != 401 {
		t.Fatal("session survived logout")
	}
}

func TestBodyRules(t *testing.T) {
	r := newRig(t)
	sec := r.user("alice", RoleAdmin, adminPW)
	seedDevice(t, r)
	c := r.login("alice", adminPW, sec)
	const p = "/api/v1/devices/aa:bb:cc:dd:ee:01/name"
	if w := c.post(p, map[string]any{"name": "a", "extra": 1}); w.Code != 400 {
		t.Errorf("unknown field accepted: %d", w.Code)
	}
	if w := r.do(c, "POST", p, []byte(`{"name":"a"}{"name":"b"}`), map[string]string{"X-CSRF-Token": c.csrf}); w.Code != 400 {
		t.Errorf("trailing JSON accepted: %d", w.Code)
	}
	if w := r.do(c, "POST", p, []byte(`name=a`), map[string]string{"X-CSRF-Token": c.csrf, "Content-Type": "application/x-www-form-urlencoded"}); w.Code != 415 {
		t.Errorf("form post accepted: %d", w.Code)
	}
	if w := c.post(p, map[string]string{"name": strings.Repeat("a", 70<<10)}); w.Code != 400 {
		t.Errorf("oversize body accepted: %d", w.Code)
	}
}

func TestConfirmationAndReasonRequired(t *testing.T) {
	r := newRig(t)
	sec := r.user("alice", RoleAdmin, adminPW)
	c := r.login("alice", adminPW, sec)
	for _, p := range []string{"/api/v1/firewall/actions/1/approve"} {
		if w := c.post(p, map[string]any{}); w.Code != 400 || !strings.Contains(w.Body.String(), "confirmation-required") {
			t.Errorf("%s without confirm: %d %s", p, w.Code, w.Body)
		}
	}
	for _, p := range []string{"/api/v1/firewall/actions/1/lift", "/api/v1/firewall/actions/1/reject", "/api/v1/scanner/x/release", "/api/v1/scanner/x/delete", "/api/v1/endpoints/agents/001/revoke"} {
		if w := c.post(p, map[string]any{"confirm": true}); w.Code != 400 || !strings.Contains(w.Body.String(), "reason-required") {
			t.Errorf("%s without reason: %d %s", p, w.Code, w.Body)
		}
	}
}

func TestSecurityHeadersAndStatic(t *testing.T) {
	r := newRig(t)
	web := filepath.Join(r.dir, "web")
	os.MkdirAll(filepath.Join(web, "assets"), 0o755)
	os.WriteFile(filepath.Join(web, "index.html"), []byte("<html>app</html>"), 0o644)
	os.WriteFile(filepath.Join(web, "assets", "a.js"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(r.dir, "secret.txt"), []byte("secret"), 0o644)
	r.srv.Cfg.WebDir = web
	for _, p := range []string{"/", "/devices", "/security/deep/link"} {
		w := r.do(nil, "GET", p, nil, nil)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "app") {
			t.Errorf("%s -> %d %q", p, w.Code, w.Body)
		}
	}
	w := r.do(nil, "GET", "/", nil, nil)
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if w.Header().Get(h) == "" {
			t.Errorf("missing %s", h)
		}
	}
	if csp := w.Header().Get("Content-Security-Policy"); strings.Contains(csp, "unsafe") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("weak CSP: %s", csp)
	}
	for _, p := range []string{"/../secret.txt", "/%2e%2e/secret.txt", "/assets/../../secret.txt", "/..%2fsecret.txt"} {
		if w := r.do(nil, "GET", p, nil, nil); w.Body.String() == "secret" {
			t.Errorf("%s served a file outside the web directory", p)
		}
	}
	if w := r.do(nil, "GET", "/api/v1/devices", nil, nil); w.Header().Get("Cache-Control") != "no-store" {
		t.Error("API responses are cacheable")
	}
	if w := r.do(nil, "GET", "/api/v1/nope", nil, nil); w.Code != 404 || !strings.Contains(w.Header().Get("Content-Type"), "json") {
		t.Errorf("unknown API path: %d", w.Code)
	}
}

func TestEmptyStoresShowEmptyNotErrors(t *testing.T) {
	r := newRig(t)
	sec := r.user("alice", RoleAdmin, adminPW)
	c := r.login("alice", adminPW, sec)
	for _, p := range []string{"/api/v1/devices", "/api/v1/security/alerts", "/api/v1/security/findings", "/api/v1/overview"} {
		w := r.do(c, "GET", p, nil, nil)
		if w.Code != 200 {
			t.Errorf("%s -> %d %s", p, w.Code, w.Body)
		}
	}
	w := r.do(c, "GET", "/api/v1/devices", nil, nil)
	if !strings.Contains(w.Body.String(), `"devices":[]`) {
		t.Errorf("empty list should be [] not null: %s", w.Body)
	}
	// Subsystems without configuration say so, with 404 and no internal detail.
	w = r.do(c, "GET", "/api/v1/firewall", nil, nil)
	if w.Code != 404 || strings.Contains(w.Body.String(), r.dir) {
		t.Errorf("firewall without config: %d %s", w.Code, w.Body)
	}
}

func TestSettingsNeverContainSecrets(t *testing.T) {
	r := newRig(t)
	sec := r.user("alice", RoleAdmin, adminPW)
	c := r.login("alice", adminPW, sec)
	w := r.do(c, "GET", "/api/v1/settings", nil, nil)
	body := w.Body.String()
	for _, bad := range []string{sec, "argon2id$", adminPW} {
		if strings.Contains(body, bad) {
			t.Errorf("settings contains %q", bad)
		}
	}
	if !strings.Contains(body, `"users"`) {
		t.Error("admin should see the account list")
	}
}

func TestAuditNeverContainsPasswordsOrCodes(t *testing.T) {
	r := newRig(t)
	sec := r.user("alice", RoleAdmin, adminPW)
	r.do(nil, "POST", "/api/v1/auth/login", map[string]string{"name": "alice", "password": "wrong password here", "code": "123456"}, nil)
	r.login("alice", adminPW, sec)
	log, _ := r.auth.AuditLog(50)
	for _, e := range log {
		s := string(e.Detail) + e.User + e.Event
		if strings.Contains(s, "wrong password here") || strings.Contains(s, adminPW) || strings.Contains(s, "123456") {
			t.Errorf("secret in audit entry %+v", e)
		}
	}
}

func TestForwardedAddressIsTrustedOnlyFromLoopback(t *testing.T) {
	mk := func(remote, xff string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		r.Header.Set("Tailscale-User-Login", "owner@example.com")
		return r
	}
	if got := clientAddr(mk("127.0.0.1:5000", "100.101.102.103")); got != "100.101.102.103" {
		t.Errorf("proxied client: %s", got)
	}
	if got := clientAddr(mk("[::1]:5000", "198.51.100.7, 100.101.102.103")); got != "100.101.102.103" {
		t.Errorf("the last entry is the one the proxy added: %s", got)
	}
	if got := clientAddr(mk("203.0.113.9:5000", "100.101.102.103")); got != "203.0.113.9" {
		t.Errorf("a header from a non-loopback peer was trusted: %s", got)
	}
	if got := clientAddr(mk("127.0.0.1:5000", "not-an-ip")); got != "127.0.0.1" {
		t.Errorf("garbage forwarded address: %s", got)
	}
	if tailnetUser(mk("203.0.113.9:5000", "")) != "" || tailnetUser(mk("127.0.0.1:5000", "")) != "owner@example.com" {
		t.Error("tailnet identity trust is wrong")
	}
}

func TestRemoteLoginIsRateLimitedPerDeviceAndAudited(t *testing.T) {
	r := newRig(t)
	sec := r.user("alice", RoleAdmin, adminPW)
	hdr := func(ip string) map[string]string {
		return map[string]string{"X-Forwarded-For": ip, "Tailscale-User-Login": "owner@example.com"}
	}
	body := map[string]string{"name": "nobody", "password": "wrong password here", "code": "000000"} // unknown account: no lockout, only the per-address limit
	send := func(ip string) int {
		req := httptest.NewRequest("POST", "/api/v1/auth/login", bytes.NewReader(func() []byte { b, _ := json.Marshal(body); return b }()))
		req.RemoteAddr = "127.0.0.1:4444" // the Serve proxy
		req.Header.Set("Content-Type", "application/json")
		for k, v := range hdr(ip) {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		r.h.ServeHTTP(w, req)
		return w.Code
	}
	for i := 0; i < 10; i++ {
		send("100.64.0.1")
	}
	if send("100.64.0.1") != 429 {
		t.Error("the eleventh attempt from one device was not limited")
	}
	if send("100.64.0.2") == 429 {
		t.Error("one device's failures locked out another device behind the same proxy")
	}
	good := map[string]string{"name": "alice", "password": adminPW, "code": r.code(sec)}
	body = good
	if send("100.64.0.3") != 200 {
		t.Fatal("login through the proxy failed")
	}
	log, _ := r.auth.AuditLog(50)
	found := false
	for _, e := range log {
		if e.Event == "remote-access" && e.IP == "100.64.0.3" && strings.Contains(string(e.Detail), "owner@example.com") {
			found = true
		}
	}
	if !found {
		t.Error("no remote-access audit record naming the device address and tailnet user")
	}
}
