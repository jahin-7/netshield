package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func hardeningBackend(t *testing.T) (*Backend, string) {
	t.Helper()
	root := t.TempDir()
	state := filepath.Join(root, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	b := &Backend{StateDir: state,
		NotifyPath: filepath.Join(root, "notify.json"), BackupPath: filepath.Join(root, "backup.json"),
		Gateway: filepath.Join(root, "gateway.json")}
	return b, root
}

func find(cs []Check, name string) Check {
	for _, c := range cs {
		if c.Name == name {
			return c
		}
	}
	return Check{Name: name, State: "absent"}
}

func TestConfigCheckMissingIsNotAFailureButInvalidIs(t *testing.T) {
	b, root := hardeningBackend(t)
	cs := b.ConfigChecks()
	if Bad(cs) || find(cs, "gateway").State != "not-configured" {
		t.Fatalf("a server with no gateway files must pass: %+v", cs)
	}
	if err := os.WriteFile(filepath.Join(root, "notify.json"), []byte(`{"version":1,"enabled":true,"ntfy":{"url":"http://example.com"}}`), 0o640); err != nil {
		t.Fatal(err)
	}
	cs = b.ConfigChecks()
	if n := find(cs, "notify"); n.State != "bad" || !strings.Contains(n.Detail, "notify.json") {
		t.Fatalf("an invalid file must fail and name the file: %+v", n)
	}
	if !Bad(cs) {
		t.Fatal("Bad must report it")
	}
}

func TestDoctorFlagsSecretsAndStateReadableByOthers(t *testing.T) {
	b, root := hardeningBackend(t)
	pw := filepath.Join(root, "restic-password")
	tok := filepath.Join(root, "ntfy-token")
	for _, p := range []string{pw, tok} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil { // wrong on purpose
			t.Fatal(err)
		}
	}
	staging := filepath.Join(root, "staging")
	bk := `{"version":1,"restic":"restic","repo":"` + filepath.Join(root, "repo") + `","password_file":"` + pw + `","config_dir":"` + root + `","staging":"` + staging + `","keep":{"daily":7,"weekly":4,"monthly":6},"min_free_mb":1}`
	nt := `{"version":1,"enabled":false,"ntfy":{"url":"http://127.0.0.1:2586","topic":"abcdefgh12345678","token_file":"` + tok + `"},"min_level":"high","quiet_start":"23:00","quiet_end":"07:00","timezone":"Asia/Dhaka","cooldown_minutes":30,"max_per_hour":10,"retention_days":90}`
	os.WriteFile(b.BackupPath, []byte(bk), 0o640)
	os.WriteFile(b.NotifyPath, []byte(nt), 0o640)
	if err := os.Chmod(b.StateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cs := b.Doctor()
	for _, name := range []string{"state directory", "restic password", "ntfy token"} {
		if c := find(cs, name); c.State != "bad" {
			t.Errorf("%s must be flagged: %+v", name, c)
		}
	}
	// fix everything: all checks pass
	os.Chmod(b.StateDir, 0o700)
	os.Chmod(pw, 0o600)
	os.Chmod(tok, 0o600)
	cs = b.Doctor()
	if Bad(cs) {
		t.Fatalf("a correct install must pass: %+v", cs)
	}
	// plaintext left by an interrupted backup is a failure
	os.MkdirAll(staging, 0o700)
	if c := find(b.Doctor(), "backup staging"); c.State != "bad" {
		t.Fatalf("leftover staging must be flagged: %+v", c)
	}
	// a secret named in the config but absent is a failure
	os.RemoveAll(staging)
	os.Remove(tok)
	if c := find(b.Doctor(), "ntfy token"); c.State != "bad" {
		t.Fatalf("a missing secret must be flagged: %+v", c)
	}
}

func TestOverviewAndAlertsShowAFailingCheck(t *testing.T) {
	b, root := hardeningBackend(t)
	pw := filepath.Join(root, "restic-password")
	os.WriteFile(pw, []byte("x"), 0o644) // too open on purpose
	bk := `{"version":1,"restic":"restic","repo":"` + filepath.Join(root, "repo") + `","password_file":"` + pw + `","config_dir":"` + root + `","staging":"` + filepath.Join(root, "staging") + `","keep":{"daily":7,"weekly":4,"monthly":6},"min_free_mb":1}`
	os.WriteFile(b.BackupPath, []byte(bk), 0o640)
	var perm *Protection
	for _, p := range b.healthProtections() {
		if p.Name == "Secret file permissions" {
			p := p
			perm = &p
		}
	}
	if perm == nil || perm.State != "degraded" || !strings.Contains(perm.Detail, "restic password") {
		t.Fatalf("the overview must show the failing secret: %+v", perm)
	}
	found := false
	for _, a := range b.healthAlerts() {
		if a.Key == "config" {
			found = true
		}
	}
	if !found {
		t.Fatal("a failing check must raise an alert")
	}
	os.Chmod(pw, 0o600)
	for _, a := range b.healthAlerts() {
		if a.Key == "config" {
			t.Fatal("no alert once the permissions are right")
		}
	}
}

func TestStaleFeedAndRuleUpdateAreVisibleAndAlert(t *testing.T) {
	b, root := hardeningBackend(t)
	copyCfg := func(src, dst string) string {
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(root, dst)
		if err := os.WriteFile(p, data, 0o640); err != nil {
			t.Fatal(err)
		}
		return p
	}
	b.DNSPath = copyCfg("../../configs/dns-lab.json", "dns.json")
	b.IDSPath = copyCfg("../../configs/ids-lab.json", "ids.json")
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	b.Now = func() time.Time { return now }

	meta := func(dir, file, names string, age time.Duration) {
		os.MkdirAll(filepath.Join(b.StateDir, dir), 0o700)
		var ents []string
		for _, n := range strings.Split(names, ",") {
			ts := now.Add(-age).Format(time.RFC3339)
			ents = append(ents, `"`+n+`":{"source":"x","last_attempt":"`+ts+`","last_success":"`+ts+`","count":3,"sha256":"00"}`)
		}
		os.WriteFile(filepath.Join(b.StateDir, dir, file), []byte("{"+strings.Join(ents, ",")+"}"), 0o600)
	}
	status := func(name string) Protection {
		for _, p := range b.healthProtections() {
			if p.Name == name {
				return p
			}
		}
		return Protection{Name: name, State: "absent"}
	}
	hasAlert := func() bool {
		for _, a := range b.healthAlerts() {
			if a.Key == "feeds" {
				return true
			}
		}
		return false
	}

	// never updated: both are missing, which is a problem, not a silent unknown
	if p := status("DNS feeds"); p.State != "degraded" || !strings.Contains(p.Detail, "missing") {
		t.Fatalf("a feed that never updated must show: %+v", p)
	}
	if !hasAlert() {
		t.Fatal("never-updated feeds must raise an alert")
	}
	// fresh
	meta("dns", "feeds.json", "malware,phishing,c2,ads", time.Hour)
	meta("ids", "rules.json", "netshield-test", time.Hour)
	if p := status("DNS feeds"); p.State != "ok" {
		t.Fatalf("fresh feeds: %+v", p)
	}
	if p := status("IDS rules"); p.State != "ok" || hasAlert() {
		t.Fatalf("fresh rules: %+v alert=%v", p, hasAlert())
	}
	// older than max_age (168h)
	meta("dns", "feeds.json", "malware,phishing,c2,ads", 200*time.Hour)
	meta("ids", "rules.json", "netshield-test", 200*time.Hour)
	if p := status("DNS feeds"); p.State != "degraded" || !strings.Contains(p.Detail, "stale") {
		t.Fatalf("stale feeds: %+v", p)
	}
	if p := status("IDS rules"); p.State != "degraded" || !strings.Contains(p.Detail, "stale") {
		t.Fatalf("stale rules: %+v", p)
	}
	if !hasAlert() {
		t.Fatal("stale feeds must raise an alert")
	}
}

func openTestAuth(t *testing.T) (*Auth, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dashboard.db")
	a, err := OpenAuth(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	return a, path
}

func TestAuditChainDetectsEditDeleteAndInsert(t *testing.T) {
	for _, tc := range []struct {
		name, sql, want string
	}{
		{"edit", `UPDATE audit SET user='someone-else' WHERE id=3`, "edited"},
		{"delete a middle row", `DELETE FROM audit WHERE id=3`, "deleted or inserted"},
		{"delete the first row", `DELETE FROM audit WHERE id=1`, "rows before it were deleted"},
		{"insert an unchained row", `INSERT INTO audit (ts,user,role,ip,event,detail) VALUES (1,'x','admin','1.2.3.4','login','{}')`, "no hash"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := openTestAuth(t)
			for i := 0; i < 6; i++ {
				if err := a.Audit("u", "admin", "127.0.0.1", "ev", map[string]int{"i": i}); err != nil {
					t.Fatal(err)
				}
			}
			if n, head, err := a.AuditVerify(); err != nil || n != 6 || head == "" {
				t.Fatalf("a clean log must verify: %d %q %v", n, head, err)
			}
			if _, err := a.db.Exec(tc.sql); err != nil {
				t.Fatal(err)
			}
			_, _, err := a.AuditVerify()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want an error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestAuditChainAcceptsRowsWrittenBeforeTheChainAndConcurrentWriters(t *testing.T) {
	a, path := openTestAuth(t)
	// two rows from an older version: no hash
	for i := 0; i < 2; i++ {
		if _, err := a.db.Exec(`INSERT INTO audit (ts,user,role,ip,event,detail) VALUES (1,'old','admin','127.0.0.1','login','{}')`); err != nil {
			t.Fatal(err)
		}
	}
	// a second handle on the same file, as the user command is in production
	b, err := OpenAuth(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	done := make(chan error, 2)
	for _, w := range []*Auth{a, b} {
		go func(w *Auth) {
			for i := 0; i < 25; i++ {
				if err := w.Audit("u", "admin", "127.0.0.1", "ev", nil); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}(w)
	}
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	n, _, err := a.AuditVerify()
	if err != nil || n != 50 {
		t.Fatalf("legacy rows are skipped and 50 concurrent rows must chain: %d %v", n, err)
	}
}

func TestDoctorFlagsReadableDatabasesAndForeignDirs(t *testing.T) {
	b, _ := hardeningBackend(t)
	db := filepath.Join(b.StateDir, "notify", "notify.db")
	os.MkdirAll(filepath.Dir(db), 0o700)
	if err := os.WriteFile(db, nil, 0o644); err != nil { // as a hand-run command with umask 022 leaves it
		t.Fatal(err)
	}
	if c := find(b.Doctor(), "database files"); c.State != "bad" {
		t.Fatalf("a world-readable database must be flagged: %+v", c)
	}
	os.Chmod(db, 0o600)
	if c := find(b.Doctor(), "database files"); c.State != "ok" {
		t.Fatalf("a private database must pass: %+v", c)
	}
	if os.Geteuid() == 0 {
		return // root can read any directory
	}
	odd := filepath.Join(b.StateDir, "scan")
	os.MkdirAll(odd, 0o700)
	os.Chmod(odd, 0) // stands in for a directory owned by another account
	defer os.Chmod(odd, 0o700)
	if c := find(b.Doctor(), "state directory contents"); c.State != "bad" {
		t.Fatalf("an unreadable directory in the state dir must be flagged: %+v", c)
	}
}
