package backup

import (
	"context"
	"database/sql"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/jahin-7/netshield/internal/execx"
)

// The child process may only write files up to 100 KB, which is how a full
// disk looks to a writer. Its backup of a larger database must fail cleanly:
// no restic run, no staging left behind, the failure recorded.
func TestDiskFullDuringStagingFailsCleanly(t *testing.T) {
	if os.Getenv("NS_DISKFULL_CHILD") == "1" {
		backupChild()
		return
	}
	e := newEnv(t, &execx.Fake{})
	db, err := sql.Open("sqlite", filepath.Join(e.state, "big.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE t (v TEXT)`); err != nil {
		t.Fatal(err)
	}
	blob := strings.Repeat("x", 4096)
	for i := 0; i < 100; i++ { // about 400 KB
		if _, err := db.Exec(`INSERT INTO t VALUES (?)`, blob+string(rune('a'+i%26))+string(rune('A'+i/26))); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	cmd := exec.Command(os.Args[0], "-test.run=TestDiskFullDuringStagingFailsCleanly")
	cmd.Env = append(os.Environ(), "NS_DISKFULL_CHILD=1", "NS_ROOT="+e.root)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "PASS") {
		t.Fatalf("child: %v\n%s", err, out)
	}
	s, _ := ReadStatus(e.state, "backup")
	if s == nil || s.OK || s.Error == "" {
		t.Fatalf("the failure was not recorded: %+v", s)
	}
}

func backupChild() {
	root := os.Getenv("NS_ROOT")
	fake := &execx.Fake{}
	cfg := &ResticConfig{Version: 1, Restic: "restic", Repo: filepath.Join(root, "repo"), PasswordFile: filepath.Join(root, "pw"),
		ConfigDir: filepath.Join(root, "etc"), Staging: filepath.Join(root, "staging"), Keep: Keep{Daily: 7}, MinFreeMB: 0}
	signal.Ignore(syscall.SIGXFSZ)
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 100 << 10, Max: 100 << 10}); err != nil {
		println("setrlimit:", err.Error())
		os.Exit(1)
	}
	r := &Restic{Cfg: cfg, StateDir: filepath.Join(root, "state"), Run: fake}
	err := r.Backup(context.Background())
	if err != nil {
		println("backup failed as expected:", err.Error())
	}
	if err == nil {
		println("FAIL: the backup reported success although a file could not be written")
		os.Exit(1)
	}
	if len(fake.Calls) != 0 {
		println("FAIL: restic ran on an incomplete staging area")
		os.Exit(1)
	}
	if _, err := os.Stat(cfg.Staging); !os.IsNotExist(err) {
		println("FAIL: staging left behind")
		os.Exit(1)
	}
	println("PASS")
	os.Exit(0)
}
