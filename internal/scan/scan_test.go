package scan

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jahin-7/netshield/internal/execx"
)

// A harmless marker the fake engine treats as "malware". Real detection is
// tested against ClamAV and the EICAR test file in tests/lab/test_scan.sh.
const marker = "NETSHIELD-FAKE-ENGINE-MARKER"

type fakeClamd struct {
	ln      net.Listener
	mu      sync.Mutex
	block   chan struct{} // when set, INSTREAM waits for it
	reply   string        // overrides the verdict line
	scanned int
}

func newFakeClamd(t *testing.T) (*fakeClamd, *Clamd) {
	t.Helper()
	dir, err := os.MkdirTemp("", "nsc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeClamd{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f, &Clamd{Network: "unix", Address: sock}
}

func readCmd(c net.Conn) string {
	var b []byte
	one := make([]byte, 1)
	for {
		if _, err := c.Read(one); err != nil || one[0] == 0 {
			return string(b)
		}
		b = append(b, one[0])
	}
}

func (f *fakeClamd) serve(c net.Conn) {
	defer c.Close()
	switch readCmd(c) {
	case "zPING":
		c.Write([]byte("PONG\x00"))
	case "zVERSION":
		c.Write([]byte("ClamAV 9.9.9/12345/Fri Nov 27 00:00:00 2026\x00"))
	case "zINSTREAM":
		var data []byte
		for {
			var hdr [4]byte
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(hdr[:])
			if n == 0 {
				break
			}
			chunk := make([]byte, n)
			if _, err := io.ReadFull(c, chunk); err != nil {
				return
			}
			data = append(data, chunk...)
		}
		f.mu.Lock()
		f.scanned++
		block, reply := f.block, f.reply
		f.mu.Unlock()
		if block != nil {
			<-block
		}
		switch {
		case reply != "":
			c.Write([]byte(reply + "\x00"))
		case bytes.Contains(data, []byte(marker)):
			c.Write([]byte("stream: Fake.Test-Signature FOUND\x00"))
		default:
			c.Write([]byte("stream: OK\x00"))
		}
	}
}

func testConfig() *Config {
	return &Config{Version: 1, MaxBytes: 1 << 20, RatePerMinute: 100, TimeoutSeconds: 10, MaxConcurrent: 2,
		Engine: Engine{Binary: "clamd", DatabaseDir: "/nonexistent", StartSeconds: 5}}
}

func newService(t *testing.T, cfg *Config, clam *Clamd) *Service {
	t.Helper()
	db, err := OpenDB(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s := &Service{Cfg: cfg, DB: db, Dir: filepath.Join(t.TempDir(), "scan"), Clam: clam}
	if err := s.Init(); err != nil {
		t.Fatal(err)
	}
	return s
}

func scanBytes(t *testing.T, s *Service, name, content string) *Scan {
	t.Helper()
	rec, err := s.Scan(context.Background(), strings.NewReader(content), name, "tester")
	if err != nil {
		t.Fatalf("scan %s: %v", name, err)
	}
	return rec
}

func TestCleanFileIsHashedTypedAndStoredNonExecutable(t *testing.T) {
	_, clam := newFakeClamd(t)
	s := newService(t, testConfig(), clam)
	rec := scanBytes(t, s, "notes.txt", "hello, harmless world\n")
	if rec.Verdict != VerdictClean || rec.Location != LocClean || rec.DetectedType != "text" {
		t.Fatalf("%+v", rec)
	}
	if len(rec.SHA256) != 64 || rec.Size != 22 {
		t.Fatalf("hash/size: %+v", rec)
	}
	fi, err := os.Stat(s.path(LocClean, rec.ID))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o400 {
		t.Errorf("stored mode %v, want 0400 (no execute bit)", fi.Mode().Perm())
	}
	if rec.Engine != "ClamAV 9.9.9" || rec.SigVersion != "12345" {
		t.Errorf("engine/signature version not recorded: %+v", rec)
	}
	if left, _ := os.ReadDir(filepath.Join(s.Dir, "staging")); len(left) != 0 {
		t.Errorf("staging not empty: %v", left)
	}
	got, err := fileHash(s.path(LocClean, rec.ID))
	if err != nil || got != rec.SHA256 {
		t.Errorf("recorded hash %s != stored file %s (%v)", rec.SHA256, got, err)
	}
}

func TestDetectedFileGoesToQuarantineAndNeverRuns(t *testing.T) {
	f, clam := newFakeClamd(t)
	s := newService(t, testConfig(), clam)
	proof := filepath.Join(t.TempDir(), "RAN")
	// A script that would leave proof if anything ever executed it.
	script := "#!/bin/sh\ntouch " + proof + "\n# " + marker + "\n"
	rec := scanBytes(t, s, "invoice.pdf", script)
	if rec.Verdict != VerdictInfected || rec.Location != LocQuarantine || rec.Signature != "Fake.Test-Signature" {
		t.Fatalf("%+v", rec)
	}
	if !rec.Executable || rec.DetectedType != "script" || !rec.NameMismatch {
		t.Errorf("a script named .pdf should be typed as an executable with a mismatch: %+v", rec)
	}
	if _, err := os.Stat(proof); err == nil {
		t.Fatal("the uploaded script was executed")
	}
	fi, _ := os.Stat(s.path(LocQuarantine, rec.ID))
	if fi.Mode().Perm()&0o111 != 0 || fi.Mode().Perm() != 0o400 {
		t.Errorf("quarantined mode %v", fi.Mode().Perm())
	}
	d, _ := os.Stat(filepath.Join(s.Dir, LocQuarantine))
	if d.Mode().Perm() != 0o700 {
		t.Errorf("quarantine dir mode %v", d.Mode().Perm())
	}
	// More scans never remove it.
	scanBytes(t, s, "a.txt", "clean")
	f.mu.Lock()
	f.reply = "stream: OK"
	f.mu.Unlock()
	scanBytes(t, s, "b.txt", "clean")
	if _, err := os.Stat(s.path(LocQuarantine, rec.ID)); err != nil {
		t.Fatal("a quarantined file disappeared without an explicit delete")
	}
}

func TestRejectionsLeaveNoFileAndAreRecorded(t *testing.T) {
	_, clam := newFakeClamd(t)
	cfg := testConfig()
	cfg.MaxBytes = 2048
	cfg.RejectTypes = []string{"elf"}
	s := newService(t, cfg, clam)
	big := scanBytes(t, s, "big.bin", strings.Repeat("A", 5000))
	empty := scanBytes(t, s, "empty.txt", "")
	elf := scanBytes(t, s, "x.dat", "\x7fELF....")
	for rec, reason := range map[*Scan]string{big: "too-large", empty: "empty", elf: "type-blocked"} {
		if rec.Verdict != VerdictRejected || rec.Reason != reason || rec.Location != LocNone {
			t.Errorf("%s: %+v", reason, rec)
		}
	}
	if big.Size != cfg.MaxBytes+1 {
		t.Errorf("an oversize upload must stop being read just past the limit, read %d", big.Size)
	}
	for _, d := range []string{"staging", LocClean, LocQuarantine, LocUnscanned} {
		if left, _ := os.ReadDir(filepath.Join(s.Dir, d)); len(left) != 0 {
			t.Errorf("%s holds files after rejections: %v", d, left)
		}
	}
	if n, _ := s.DB.CountSince(time.Now().Add(-time.Minute)); n != 3 {
		t.Errorf("rejections must be recorded (and count toward the rate limit): %d", n)
	}
}

func TestScannerDownIsAnErrorNeverClean(t *testing.T) {
	s := newService(t, testConfig(), &Clamd{Network: "unix", Address: "/nonexistent/clamd.sock"})
	rec := scanBytes(t, s, "doc.txt", "hello")
	if rec.Verdict != VerdictError || rec.Location != LocUnscanned || !strings.Contains(rec.Reason, "scanner-unavailable") {
		t.Fatalf("%+v", rec)
	}
	if _, err := os.Stat(s.path(LocClean, rec.ID)); err == nil {
		t.Fatal("an unscanned file was placed with the clean files")
	}
}

func TestEngineErrorRepliesAreErrors(t *testing.T) {
	f, clam := newFakeClamd(t)
	f.reply = "INSTREAM size limit exceeded. ERROR"
	s := newService(t, testConfig(), clam)
	rec := scanBytes(t, s, "doc.txt", "hello")
	if rec.Verdict != VerdictError || rec.Location != LocUnscanned {
		t.Fatalf("%+v", rec)
	}
}

func TestRateLimitAndConcurrency(t *testing.T) {
	f, clam := newFakeClamd(t)
	cfg := testConfig()
	cfg.RatePerMinute, cfg.MaxConcurrent = 3, 1
	s := newService(t, cfg, clam)
	for i := 0; i < 3; i++ {
		scanBytes(t, s, "a.txt", "x")
	}
	if _, err := s.Scan(context.Background(), strings.NewReader("x"), "a.txt", "t"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("4th upload in a minute: %v", err)
	}
	s.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	f.block = make(chan struct{})
	done := make(chan struct{})
	go func() { scanBytes(t, s, "slow.txt", "x"); close(done) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		f.mu.Lock()
		n := f.scanned
		f.mu.Unlock()
		if n >= 4 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := s.Scan(context.Background(), strings.NewReader("y"), "b.txt", "t"); !errors.Is(err, ErrBusy) {
		t.Fatalf("second concurrent scan: %v", err)
	}
	close(f.block)
	<-done
}

func TestTimeoutIsAnError(t *testing.T) {
	f, clam := newFakeClamd(t)
	f.block = make(chan struct{})
	defer close(f.block)
	cfg := testConfig()
	cfg.TimeoutSeconds = 1
	s := newService(t, cfg, clam)
	rec := scanBytes(t, s, "slow.txt", "x")
	if rec.Verdict != VerdictError || rec.Reason != "scan-timeout" {
		t.Fatalf("%+v", rec)
	}
}

func TestReleaseNeedsApprovalReasonAndAnIntactFile(t *testing.T) {
	_, clam := newFakeClamd(t)
	s := newService(t, testConfig(), clam)
	rec := scanBytes(t, s, "bad.txt", marker)
	if _, err := s.Release(rec.ID, "owner", ""); err == nil {
		t.Error("release without a reason accepted")
	}
	if _, err := s.Release(rec.ID, "", "why"); err == nil {
		t.Error("release without an actor accepted")
	}
	clean := scanBytes(t, s, "ok.txt", "fine")
	if _, err := s.Release(clean.ID, "owner", "x"); !errors.Is(err, ErrBadState) {
		t.Errorf("releasing a clean file: %v", err)
	}
	// Tampering with the quarantined copy blocks release.
	p := s.path(LocQuarantine, rec.ID)
	os.Chmod(p, 0o600)
	os.WriteFile(p, []byte("changed"), 0o600)
	if _, err := s.Release(rec.ID, "owner", "false positive"); err == nil || !strings.Contains(err.Error(), "hash") {
		t.Fatalf("tampered file released: %v", err)
	}
	// An intact one releases, stays non-executable, and is audited.
	ok := scanBytes(t, s, "bad2.txt", marker+"2")
	dst, err := s.Release(ok.ID, "owner", "reviewed: test string")
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(dst)
	if fi.Mode().Perm() != 0o400 {
		t.Errorf("released mode %v", fi.Mode().Perm())
	}
	got, _ := s.DB.Get(ok.ID)
	if got.Location != LocReleased || got.ReleasedBy != "owner" || got.ReleaseReason == "" || got.Verdict != VerdictInfected {
		t.Errorf("%+v", got)
	}
	log, _ := s.DB.AuditLog(20, ok.ID)
	var ev []string
	for _, e := range log {
		ev = append(ev, e.Event)
	}
	if strings.Join(ev, ",") != "release,scan" {
		t.Errorf("audit = %v", ev)
	}
	if _, err := s.Release(ok.ID, "owner", "again"); !errors.Is(err, ErrBadState) {
		t.Errorf("double release: %v", err)
	}
}

func TestExplicitDeleteAndRescan(t *testing.T) {
	f, clam := newFakeClamd(t)
	s := newService(t, testConfig(), clam)
	rec := scanBytes(t, s, "later.txt", "will become bad")
	f.mu.Lock()
	f.reply = "stream: Newly.Added-Signature FOUND"
	f.mu.Unlock()
	again, err := s.Rescan(context.Background(), rec.ID, "owner")
	if err != nil || again.Verdict != VerdictInfected || again.Location != LocQuarantine {
		t.Fatalf("%+v %v", again, err)
	}
	if _, err := os.Stat(s.path(LocClean, rec.ID)); err == nil {
		t.Error("clean copy left behind after the move")
	}
	if err := s.Delete(rec.ID, "owner", ""); err == nil {
		t.Error("delete without a reason accepted")
	}
	if err := s.Delete(rec.ID, "owner", "confirmed malware"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.path(LocQuarantine, rec.ID)); err == nil {
		t.Error("file still present after delete")
	}
	if _, err := s.Rescan(context.Background(), rec.ID, "owner"); !errors.Is(err, ErrBadState) {
		t.Errorf("rescan of a deleted file: %v", err)
	}
}

func TestPrivateDirectoriesAndSymlinkRefusal(t *testing.T) {
	_, clam := newFakeClamd(t)
	s := newService(t, testConfig(), clam)
	os.Chmod(filepath.Join(s.Dir, LocQuarantine), 0o755)
	if err := s.Init(); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(s.Dir, LocQuarantine)); fi.Mode().Perm() != 0o700 {
		t.Errorf("Init must tighten an open quarantine directory, got %v", fi.Mode().Perm())
	}
	os.Remove(filepath.Join(s.Dir, LocClean))
	os.Symlink(t.TempDir(), filepath.Join(s.Dir, LocClean))
	if err := s.Init(); err == nil {
		t.Error("a symlinked storage directory was accepted")
	}
}

func TestNoProcessExecutionInThePackage(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		if strings.Contains(string(b), `"os/exec"`) || strings.Contains(string(b), "syscall.Exec") {
			t.Errorf("%s starts processes directly; use execx with fixed commands only", f)
		}
	}
}

func TestYaraPinnedRulesAndMatches(t *testing.T) {
	_, clam := newFakeClamd(t)
	rules := filepath.Join(t.TempDir(), "r.yar")
	os.WriteFile(rules, []byte("rule x { condition: false }"), 0o600)
	y := &YaraScanner{Binary: "yara", Rules: rules}
	y.SHA256, _ = y.RulesHash()
	fake := &execx.Fake{Handler: func(c execx.Call) (string, error) {
		if last := c.Args[len(c.Args)-1]; strings.Contains(last, "/staging/") {
			return "yara_marker " + last + "\n", nil
		}
		return "", nil
	}}
	y.Run = fake
	cfg := testConfig()
	s := newService(t, cfg, clam)
	s.Yara = y
	if err := s.Init(); err != nil {
		t.Fatal(err)
	}
	rec := scanBytes(t, s, "doc.txt", "clean to ClamAV")
	if rec.Verdict != VerdictSuspicious || rec.Location != LocQuarantine || len(rec.YaraMatches) != 1 || rec.YaraRules != y.SHA256 {
		t.Fatalf("%+v", rec)
	}
	// A changed ruleset no longer matches the pin.
	os.WriteFile(rules, []byte("rule y { condition: false }"), 0o600)
	if err := s.Init(); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Errorf("ruleset change not detected: %v", err)
	}
}

func TestParsers(t *testing.T) {
	if v, err := ParseReply("stream: OK"); err != nil || v.Found {
		t.Error("OK")
	}
	if v, err := ParseReply("stream: Win.Test.EICAR_HDB-1 FOUND"); err != nil || !v.Found || v.Signature != "Win.Test.EICAR_HDB-1" {
		t.Error("FOUND")
	}
	for _, bad := range []string{"", "stream: ERROR", "INSTREAM size limit exceeded. ERROR", "stream:  FOUND"} {
		if _, err := ParseReply(bad); !errors.Is(err, ErrScan) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if e, s := ParseVersion("ClamAV 1.5.4/28194/Wed Nov 25 12:26:59 2026"); e != "ClamAV 1.5.4" || s != "28194" {
		t.Error("version")
	}
}

func TestFileTypes(t *testing.T) {
	cases := []struct {
		head, label string
		exec        bool
	}{
		{"\x7fELFxx", "elf", true}, {"MZ\x90", "pe", true}, {"#!/bin/sh", "script", true}, {"%PDF-1.7", "pdf", false},
		{"PK\x03\x04", "zip", false}, {"\x89PNG\r\n", "png", false}, {"plain words", "text", false}, {"", "empty", false},
	}
	for _, c := range cases {
		if l, e := DetectType([]byte(c.head)); l != c.label || e != c.exec {
			t.Errorf("%q = %s,%v want %s,%v", c.head, l, e, c.label, c.exec)
		}
	}
	for name, want := range map[string]bool{"holiday.jpg": false, "setup.exe": false, "notes": false} {
		if got := Mismatch(name, "pe", true); name == "holiday.jpg" && got != true {
			t.Errorf("exe disguised as jpg not flagged")
		} else if name != "holiday.jpg" && got != want {
			t.Errorf("%s mismatch=%v", name, got)
		}
	}
	if !Mismatch("a.png", "pdf", false) || Mismatch("a.png", "png", false) || Mismatch("a.weird", "pdf", false) {
		t.Error("known-type mismatch rules")
	}
	for in, want := range map[string]string{"../../etc/passwd": "passwd", "a b\x00c.txt": "a_b_c.txt", "..hidden": "hidden", "": "upload", `C:\x\evil.exe`: "evil.exe"} {
		if got := SafeName(in); got != want {
			t.Errorf("SafeName(%q) = %q, want %q", in, got, want)
		}
	}
	if len(SafeName(strings.Repeat("a", 500))) != 100 {
		t.Error("long names must be shortened")
	}
}

func TestConfigValidation(t *testing.T) {
	if err := testConfig().Validate(); err != nil {
		t.Fatal(err)
	}
	mut := map[string]func(*Config){
		"version":      func(c *Config) { c.Version = 2 },
		"tiny max":     func(c *Config) { c.MaxBytes = 10 },
		"huge max":     func(c *Config) { c.MaxBytes = 1 << 40 },
		"rate":         func(c *Config) { c.RatePerMinute = 0 },
		"timeout":      func(c *Config) { c.TimeoutSeconds = 0 },
		"concurrency":  func(c *Config) { c.MaxConcurrent = 99 },
		"public bind":  func(c *Config) { c.Listen = "0.0.0.0:8099" },
		"lan bind":     func(c *Config) { c.Listen = "10.99.1.1:8099" },
		"hostname":     func(c *Config) { c.Listen = "localhost:8099" },
		"no engine":    func(c *Config) { c.Engine.Binary = "" },
		"start secs":   func(c *Config) { c.Engine.StartSeconds = 0 },
		"yara no hash": func(c *Config) { c.Yara = &Yara{Binary: "yara", Rules: "r"} },
	}
	for name, f := range mut {
		c := testConfig()
		f(c)
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	c := testConfig()
	c.Listen = "127.0.0.1:8099"
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
}

func TestHTTPEndpoint(t *testing.T) {
	_, clam := newFakeClamd(t)
	cfg := testConfig()
	cfg.MaxBytes = 4096
	cfg.RatePerMinute = 3
	s := newService(t, cfg, clam)
	srv := httptest.NewServer((&Server{Svc: s, Token: "sekret"}).Handler())
	defer srv.Close()
	do := func(method, path, token string, body io.Reader) *http.Response {
		req, _ := http.NewRequest(method, srv.URL+path, body)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	if r := do("GET", "/healthz", "", nil); r.StatusCode != 200 {
		t.Errorf("healthz %d", r.StatusCode)
	}
	if r := do("POST", "/v1/scan", "", strings.NewReader("x")); r.StatusCode != 401 {
		t.Errorf("no token: %d", r.StatusCode)
	}
	if r := do("POST", "/v1/scan", "wrong", strings.NewReader("x")); r.StatusCode != 401 {
		t.Errorf("wrong token: %d", r.StatusCode)
	}
	r := do("POST", "/v1/scan?name=a.txt", "sekret", strings.NewReader("hello"))
	if r.StatusCode != 200 {
		t.Fatalf("scan %d", r.StatusCode)
	}
	var rec Scan
	if err := jsonDecode(r.Body, &rec); err != nil || rec.Verdict != VerdictClean {
		t.Fatalf("%+v %v", rec, err)
	}
	if r := do("GET", "/v1/scans/"+rec.ID, "sekret", nil); r.StatusCode != 200 {
		t.Errorf("get %d", r.StatusCode)
	}
	if r := do("GET", "/v1/scans/nope", "sekret", nil); r.StatusCode != 404 {
		t.Errorf("get missing %d", r.StatusCode)
	}
	if r := do("POST", "/v1/scan", "sekret", bytes.NewReader(make([]byte, 5000))); r.StatusCode != 413 {
		t.Errorf("declared oversize: %d", r.StatusCode)
	}
	chunked := io.MultiReader(strings.NewReader(strings.Repeat("a", 3000)), strings.NewReader(strings.Repeat("b", 3000)))
	if r := do("POST", "/v1/scan", "sekret", chunked); r.StatusCode != 413 {
		t.Errorf("undeclared oversize: %d", r.StatusCode)
	}
	if r := do("POST", "/v1/scan", "sekret", strings.NewReader("")); r.StatusCode != 422 {
		t.Errorf("empty: %d", r.StatusCode)
	}
	if r := do("POST", "/v1/scan", "sekret", strings.NewReader("x")); r.StatusCode != 429 || r.Header.Get("Retry-After") == "" {
		t.Errorf("rate limit: %d", r.StatusCode)
	}
}

func jsonDecode(r io.Reader, v any) error { return json.NewDecoder(r).Decode(v) }

func TestCheckNoExec(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "store with space")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	real, _ := filepath.EvalSymlinks(dir)
	esc := strings.ReplaceAll(real, " ", `\040`)
	line := func(mp, opts string) string {
		return "40 22 259:2 / " + mp + " " + opts + " shared:1 - ext4 /dev/x rw\n"
	}
	rootMount := "22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/x rw\n"
	cases := map[string]struct {
		info string
		ok   bool
	}{
		"own noexec,nosuid,nodev mount":       {rootMount + line(esc, "rw,nosuid,nodev,noexec,relatime"), true},
		"mount lacks noexec":                  {rootMount + line(esc, "rw,nosuid,nodev,relatime"), false},
		"mount lacks nosuid":                  {rootMount + line(esc, "rw,nodev,noexec"), false},
		"only the root mount":                 {rootMount, false},
		"inside a noexec mount (inherits it)": {rootMount + line(filepath.Dir(real), "rw,nosuid,nodev,noexec"), true},
		"longest mount wins":                  {line(filepath.Dir(real), "rw,nosuid,nodev,noexec") + line(esc, "rw,relatime"), false},
	}
	for name, c := range cases {
		if err := CheckNoExec(real, strings.NewReader(c.info)); (err == nil) != c.ok {
			t.Errorf("%s: err=%v, want ok=%v", name, err, c.ok)
		}
	}
	if err := CheckNoExec(filepath.Join(root, "missing"), strings.NewReader(rootMount)); err == nil {
		t.Error("missing directory accepted")
	}
}

func TestRequireNoExecNeedsAbsoluteDataDir(t *testing.T) {
	c := testConfig()
	c.RequireNoExec = true
	if c.Validate() == nil {
		t.Error("require_noexec without data_dir accepted")
	}
	c.DataDir = "relative/dir"
	if c.Validate() == nil {
		t.Error("relative data_dir accepted")
	}
	c.DataDir = "/var/lib/netshield/scan"
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
}

func TestInitRefusesAStoreThatIsNotNoExec(t *testing.T) {
	_, clam := newFakeClamd(t)
	cfg := testConfig()
	cfg.RequireNoExec = true
	db, _ := OpenDB(filepath.Join(t.TempDir(), "s.db"))
	defer db.Close()
	s := &Service{Cfg: cfg, DB: db, Dir: filepath.Join(t.TempDir(), "scan"), Clam: clam}
	err := s.Init()
	if err == nil || !strings.Contains(err.Error(), "refusing to start") {
		t.Fatalf("a plain directory was accepted as a noexec store: %v", err)
	}
}
