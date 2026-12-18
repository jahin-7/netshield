package api

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jahin-7/netshield/internal/backup"
)

func TestDiskLevelsAndAlerts(t *testing.T) {
	r := newRig(t)
	b := r.srv.Backend
	const gb = 1 << 30
	for _, tc := range []struct {
		avail, total uint64
		level        string
	}{{50 * gb, 100 * gb, "ok"}, {10 * gb, 100 * gb, "warn"}, {1 * gb, 10 * gb, "warn"}, {4 * gb, 100 * gb, "critical"}, {300 << 20, 100 * gb, "critical"}} {
		b.DiskFree = func(string) (uint64, uint64, error) { return tc.avail, tc.total, nil }
		d, err := b.Disk()
		if err != nil || d.Level != tc.level {
			t.Errorf("avail %d MB: %+v %v want %s", tc.avail>>20, d, err, tc.level)
		}
		al := b.healthAlerts()
		if (tc.level == "ok") != (len(al) == 0) {
			t.Errorf("%s: alerts %+v", tc.level, al)
		}
		for _, a := range al {
			if tc.level == "critical" && a.Severity != "critical" {
				t.Errorf("critical disk raised %s", a.Severity)
			}
		}
	}
	b.DiskFree = func(string) (uint64, uint64, error) { return 0, 0, nil }
	if _, err := b.Disk(); err == nil {
		t.Error("a zero-size filesystem was treated as healthy")
	}
	b.DiskFree = func(string) (uint64, uint64, error) { return 0, 0, os.ErrPermission }
	found := false
	for _, p := range b.healthProtections() {
		found = found || (p.Name == "Disk space" && p.State == "unknown")
	}
	if !found {
		t.Error("an unreadable disk must show as unknown, not ok")
	}
}

func TestBackupHealthAlerts(t *testing.T) {
	r := newRig(t)
	b := r.srv.Backend
	b.DiskFree = func(string) (uint64, uint64, error) { return 50 << 30, 100 << 30, nil }
	if h, _ := b.Backups(); h != nil || len(b.healthAlerts()) != 0 {
		t.Fatal("an unconfigured machine must not alert about backups")
	}
	b.BackupPath = filepath.Join(r.dir, "backup.json")
	pw := filepath.Join(t.TempDir(), "restic-password")
	os.WriteFile(pw, []byte("x\n"), 0o600)
	valid := `{"version":1,"restic":"restic","repo":"` + filepath.Join(t.TempDir(), "repo") + `","password_file":"` + pw +
		`","config_dir":"` + t.TempDir() + `","staging":"` + filepath.Join(t.TempDir(), "staging") + `","keep":{"daily":7,"weekly":4,"monthly":6},"min_free_mb":1}`
	os.WriteFile(b.BackupPath, []byte(valid), 0o600)
	al := b.healthAlerts()
	if len(al) != 1 || !strings.HasPrefix(al[0].Ref, "backup:stale:") {
		t.Fatalf("never backed up: %+v", al)
	}
	backup.WriteStatus(r.dir, backup.Status{Kind: "backup", At: r.now.Add(-time.Hour), OK: true})
	if al := b.healthAlerts(); len(al) != 0 {
		t.Fatalf("fresh backup: %+v", al)
	}
	backup.WriteStatus(r.dir, backup.Status{Kind: "backup", At: r.now.Add(-time.Hour), OK: false, Error: "boom"})
	if al := b.healthAlerts(); len(al) != 1 || !strings.HasPrefix(al[0].Ref, "backup:failed:") {
		t.Fatalf("failed backup: %+v", al)
	}
	backup.WriteStatus(r.dir, backup.Status{Kind: "backup", At: r.now.Add(-40 * time.Hour), OK: true})
	if al := b.healthAlerts(); len(al) != 1 || !strings.HasPrefix(al[0].Ref, "backup:stale:") {
		t.Fatalf("old backup: %+v", al)
	}
	backup.WriteStatus(r.dir, backup.Status{Kind: "backup", At: r.now.Add(-time.Hour), OK: true})
	backup.WriteStatus(r.dir, backup.Status{Kind: "restore-test", At: r.now, OK: false, Error: "x"})
	if al := b.healthAlerts(); len(al) != 1 || !strings.HasPrefix(al[0].Ref, "restore:failed:") {
		t.Fatalf("failed drill: %+v", al)
	}
}

// The whole drill with the real restic: back up, restore to scratch, check
// the databases, regenerate a report from the restored data alone.
func TestRestoreDrillWithRealRestic(t *testing.T) {
	bin, err := exec.LookPath("restic")
	if err != nil {
		t.Skip("restic is not installed")
	}
	r := newRig(t)
	seedDevice(t, r)
	root := t.TempDir()
	etc := filepath.Join(root, "etc")
	os.MkdirAll(etc, 0o700)
	os.WriteFile(filepath.Join(etc, "gateway.json"), []byte(`{}`), 0o600)
	pw := filepath.Join(root, "pw")
	os.WriteFile(pw, []byte("drill password\n"), 0o600)
	repo := filepath.Join(root, "repo")
	if out, err := exec.Command(bin, "init", "--repo", repo, "--password-file", pw, "--quiet").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	cfg := fmt.Sprintf(`{"version":1,"restic":%q,"repo":%q,"password_file":%q,"config_dir":%q,"staging":%q,"keep":{"daily":7,"weekly":4,"monthly":6},"min_free_mb":1}`,
		bin, repo, pw, etc, filepath.Join(root, "staging"))
	b := r.srv.Backend
	b.BackupPath = filepath.Join(root, "backup.json")
	os.WriteFile(b.BackupPath, []byte(cfg), 0o600)
	// The dashboard's own database (accounts, TOTP secrets) is in the state dir too.
	r.user("alice", RoleAdmin, adminPW)
	r.auth.Close()

	ctx := context.Background()
	if err := b.RestoreTest(ctx); err == nil {
		t.Fatal("a restore test with no backup must fail")
	}
	if err := b.RunBackup(ctx); err != nil {
		t.Fatal(err)
	}
	if err := b.RestoreTest(ctx); err != nil {
		t.Fatal(err)
	}
	s, _ := backup.ReadStatus(r.dir, "restore-test")
	if s == nil || !s.OK || !strings.Contains(s.Detail, "regenerated from the restored data") {
		t.Fatalf("drill status %+v", s)
	}
	if _, err := os.Stat(filepath.Join(r.dir, "restore-test")); !os.IsNotExist(err) {
		t.Error("the scratch restore (it holds secrets) was left on disk")
	}
	h, _ := b.Backups()
	if h == nil || h.Stale || !h.Backup.OK || !h.RestoreTest.OK {
		t.Fatalf("health %+v", h)
	}
}
