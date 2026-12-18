package backup

import (
	"context"
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jahin-7/netshield/internal/execx"
)

const marker = "MARKER-plaintext-must-not-reach-the-repository"

type env struct {
	t     *testing.T
	root  string
	state string
	cfg   *ResticConfig
	r     *Restic
}

func needRestic(t *testing.T) string {
	p, err := exec.LookPath("restic")
	if err != nil {
		t.Skip("restic is not installed")
	}
	return p
}

func mkdb(t *testing.T, path, value string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE t (v TEXT); INSERT INTO t VALUES (?)`, value); err != nil {
		t.Fatal(err)
	}
}

func newEnv(t *testing.T, run execx.Runner) *env {
	t.Helper()
	bin := "restic"
	if run == nil {
		bin = needRestic(t)
		run = execx.OS{}
	}
	root := t.TempDir()
	e := &env{t: t, root: root, state: filepath.Join(root, "state")}
	mustWrite := func(p, s string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mkdb(t, filepath.Join(e.state, "netshield.db"), marker)
	mkdb(t, filepath.Join(e.state, "ids", "ids.db"), "ids row")
	mustWrite(filepath.Join(e.state, "reports", "s-daily-ops-1.json"), `{"report":"x"}`)
	mustWrite(filepath.Join(e.state, "diag", "snapshot-1.json"), `{}`)
	mustWrite(filepath.Join(e.state, "endpoint", "secret"), "hmac-secret")
	mustWrite(filepath.Join(e.state, "scan", "quarantine", "eicar.bin"), "QUARANTINED-SAMPLE")
	mustWrite(filepath.Join(e.root, "etc", "gateway.json"), `{"version":1}`)
	mustWrite(filepath.Join(root, "pw"), "correct horse battery staple\n")
	e.cfg = &ResticConfig{Version: 1, Restic: bin, Repo: filepath.Join(root, "repo"), PasswordFile: filepath.Join(root, "pw"),
		ConfigDir: filepath.Join(root, "etc"), Staging: filepath.Join(root, "staging"), Keep: Keep{Daily: 7, Weekly: 4, Monthly: 6}, MinFreeMB: 1}
	e.r = &Restic{Cfg: e.cfg, StateDir: e.state, Run: run, Now: func() time.Time { return time.Unix(1_800_000_000, 0) }}
	return e
}

func (e *env) init(repo, pw string) {
	e.t.Helper()
	if out, err := exec.Command(e.cfg.Restic, "init", "--repo", repo, "--password-file", pw, "--quiet").CombinedOutput(); err != nil {
		e.t.Fatalf("restic init: %v %s", err, out)
	}
}

func TestBackupRestoreWithRealRestic(t *testing.T) {
	e := newEnv(t, nil)
	e.init(e.cfg.Repo, e.cfg.PasswordFile)
	ctx := context.Background()
	if err := e.r.Backup(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(e.cfg.Staging); !os.IsNotExist(err) {
		t.Error("the staging directory (it holds secrets in clear) was left behind")
	}
	st, _ := ReadStatus(e.state, "backup")
	if st == nil || !st.OK || st.Snapshot == "" {
		t.Fatalf("status %+v", st)
	}

	// Nothing readable may be stored in the repository.
	_ = filepath.WalkDir(e.cfg.Repo, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			for _, secret := range []string{marker, "hmac-secret", "ids row", "QUARANTINED"} {
				if strings.Contains(string(b), secret) {
					t.Errorf("%q is stored unencrypted in %s", secret, p)
				}
			}
		}
		return nil
	})

	target := filepath.Join(e.root, "restore")
	dir, err := e.r.Restore(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	n, err := CheckDatabases(dir)
	if err != nil || n != 2 {
		t.Fatalf("databases checked: %d %v", n, err)
	}
	db, _ := sql.Open("sqlite", "file:"+filepath.Join(dir, "netshield.db")+"?mode=ro")
	defer db.Close()
	var v string
	if err := db.QueryRow(`SELECT v FROM t`).Scan(&v); err != nil || v != marker {
		t.Fatalf("restored row %q %v", v, err)
	}
	for _, want := range []string{"reports/s-daily-ops-1.json", "diag/snapshot-1.json", "endpoint/secret"} {
		if _, err := os.Stat(filepath.Join(dir, want)); err != nil {
			t.Errorf("%s missing from the restore", want)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "scan")); err == nil {
		t.Error("quarantined files were backed up")
	}
	if _, err := os.Stat(filepath.Join(target, e.cfg.Staging, "config", "gateway.json")); err != nil {
		t.Error("configuration missing from the restore")
	}

	// Restoring with the wrong password fails.
	bad := *e.cfg
	bad.PasswordFile = filepath.Join(e.root, "wrong")
	os.WriteFile(bad.PasswordFile, []byte("not the password"), 0o600)
	if _, err := (&Restic{Cfg: &bad, StateDir: e.state, Run: execx.OS{}}).Restore(ctx, filepath.Join(e.root, "r2")); err == nil {
		t.Fatal("restore worked with the wrong password")
	}
}

func TestWeeklyCopyIsARestorableSecondRepository(t *testing.T) {
	e := newEnv(t, nil)
	e.cfg.CopyRepo = filepath.Join(e.root, "copy-repo")
	e.cfg.CopyPassword = filepath.Join(e.root, "copy-pw")
	os.WriteFile(e.cfg.CopyPassword, []byte("a different password\n"), 0o600)
	e.init(e.cfg.Repo, e.cfg.PasswordFile)
	e.init(e.cfg.CopyRepo, e.cfg.CopyPassword)
	ctx := context.Background()
	if err := e.r.Backup(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.r.Copy(ctx); err != nil {
		t.Fatal(err)
	}
	// Restore from the copy alone, with only the copy's password.
	alt := *e.cfg
	alt.Repo, alt.PasswordFile = e.cfg.CopyRepo, e.cfg.CopyPassword
	dir, err := (&Restic{Cfg: &alt, StateDir: e.state, Run: execx.OS{}}).Restore(ctx, filepath.Join(e.root, "from-copy"))
	if err != nil {
		t.Fatal(err)
	}
	if n, err := CheckDatabases(dir); err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	if s, _ := ReadStatus(e.state, "copy"); s == nil || !s.OK {
		t.Fatalf("copy status %+v", s)
	}
}

func TestBackupRefusesWhenDiskIsTooFullAndRecordsIt(t *testing.T) {
	f := &execx.Fake{}
	e := newEnv(t, f)
	e.cfg.MinFreeMB = 1 << 30 // far more than any disk has
	err := e.r.Backup(context.Background())
	if err == nil || !strings.Contains(err.Error(), "not enough free disk space") {
		t.Fatalf("got %v", err)
	}
	if len(f.Calls) != 0 {
		t.Fatalf("restic was started: %v", f.Calls)
	}
	if s, _ := ReadStatus(e.state, "backup"); s == nil || s.OK || s.Error == "" {
		t.Fatalf("the failure was not recorded: %+v", s)
	}
	if _, err := os.Stat(e.cfg.Staging); !os.IsNotExist(err) {
		t.Error("staging left behind")
	}
}

func TestBackupFailureFromRestic(t *testing.T) {
	f := &execx.Fake{Handler: func(c execx.Call) (string, error) { return "", os.ErrPermission }}
	e := newEnv(t, f)
	if err := e.r.Backup(context.Background()); err == nil {
		t.Fatal("a failing restic was reported as success")
	}
	if s, _ := ReadStatus(e.state, "backup"); s == nil || s.OK {
		t.Fatalf("%+v", s)
	}
}

func TestStagingAndPasswordMustBeOutsideState(t *testing.T) {
	e := newEnv(t, &execx.Fake{})
	e.cfg.Staging = filepath.Join(e.state, "staging")
	if _, err := e.r.Stage(); err == nil {
		t.Fatal("staging inside the state directory accepted")
	}
	e.cfg.Staging = filepath.Join(e.root, "staging")
	e.cfg.PasswordFile = filepath.Join(e.state, "pw")
	if _, err := e.r.Stage(); err == nil {
		t.Fatal("repository password inside the state directory accepted")
	}
}

func TestCheckDatabasesCatchesDamage(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "a.db")
	mkdb(t, good, "x")
	if n, err := CheckDatabases(dir); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	b, _ := os.ReadFile(good)
	for i := 100; i < len(b) && i < 4000; i++ {
		b[i] ^= 0xFF
	}
	os.WriteFile(filepath.Join(dir, "b.db"), b, 0o600)
	if _, err := CheckDatabases(dir); err == nil {
		t.Fatal("a damaged database passed the check")
	}
	if _, err := CheckDatabases(t.TempDir()); err == nil {
		t.Fatal("an empty restore passed the check")
	}
}

func TestResticConfigValidation(t *testing.T) {
	ok := func() *ResticConfig {
		return &ResticConfig{Version: 1, Restic: "restic", Repo: "/r", PasswordFile: "/p", ConfigDir: "/c", Staging: "/s", Keep: Keep{Daily: 7}}
	}
	if err := ok().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*ResticConfig){
		"relative repo":    func(c *ResticConfig) { c.Repo = "repo" },
		"no daily":         func(c *ResticConfig) { c.Keep.Daily = 0 },
		"copy w/o pw":      func(c *ResticConfig) { c.CopyRepo = "sftp:u@h:/p" },
		"relative staging": func(c *ResticConfig) { c.Staging = "s" },
	} {
		c := ok()
		mut(c)
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// A killed restic leaves its lock behind and the next prune then refuses to run ("repository is already
// locked"). This is what a power cut or a sandbox kill did on the host. The next backup must clear the
// dead process's lock and finish.
func TestBackupClearsALockLeftByAKilledRestic(t *testing.T) {
	e := newEnv(t, nil)
	ctx := context.Background()
	if _, err := e.r.restic(ctx, "init"); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(e.cfg.Restic, "--repo", e.cfg.Repo, "--password-file", e.cfg.PasswordFile, "--no-cache", "--quiet",
		"backup", "--stdin", "--stdin-filename", "held")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	locks := filepath.Join(e.cfg.Repo, "locks")
	deadline := time.Now().Add(15 * time.Second)
	for {
		if ents, _ := os.ReadDir(locks); len(ents) > 0 {
			break
		}
		if time.Now().After(deadline) {
			cmd.Process.Kill()
			t.Fatal("the held backup never took a lock")
		}
		time.Sleep(50 * time.Millisecond)
	}
	cmd.Process.Kill()
	cmd.Wait()
	in.Close()
	if ents, _ := os.ReadDir(locks); len(ents) == 0 {
		t.Fatal("the kill left no lock, so this test proves nothing")
	}
	if _, err := e.r.restic(ctx, "forget", "--prune", "--keep-last", "1"); err == nil {
		t.Fatal("expected the stale lock to block a plain prune")
	}
	if err := e.r.Backup(ctx); err != nil {
		t.Fatalf("backup after a killed restic: %v", err)
	}
}
