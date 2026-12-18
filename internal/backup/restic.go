package backup

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver

	"github.com/jahin-7/netshield/internal/execx"
)

// ResticConfig describes the nightly encrypted backup and its weekly copy.
type ResticConfig struct {
	Version      int    `json:"version"`
	Restic       string `json:"restic"`        // executable
	Repo         string `json:"repo"`          // local repository, absolute path
	PasswordFile string `json:"password_file"` // absolute, mode 600; never inside the state directory it protects
	ConfigDir    string `json:"config_dir"`    // NetShield's configuration files, copied into the backup
	Staging      string `json:"staging"`       // scratch directory, mode 700, emptied after every run
	Keep         Keep   `json:"keep"`
	MinFreeMB    int    `json:"min_free_mb"` // refuse to start with less free space than this plus the data size
	CopyRepo     string `json:"copy_repo"`   // second repository for the weekly copy, for example sftp:user@host:/path
	CopyPassword string `json:"copy_password_file"`
}

// Keep is the snapshot retention policy.
type Keep struct {
	Daily   int `json:"daily"`
	Weekly  int `json:"weekly"`
	Monthly int `json:"monthly"`
}

// LoadResticConfig reads a configuration file, rejecting unknown fields.
func LoadResticConfig(path string) (*ResticConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var c ResticConfig
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	return &c, c.Validate()
}

// Validate checks the configuration.
func (c *ResticConfig) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported backup config version %d", c.Version)
	}
	for name, p := range map[string]string{"repo": c.Repo, "password_file": c.PasswordFile, "staging": c.Staging, "config_dir": c.ConfigDir} {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("%s must be an absolute path", name)
		}
	}
	if c.Restic == "" {
		return errors.New("restic executable is not set")
	}
	if c.Keep.Daily < 1 || c.Keep.Weekly < 0 || c.Keep.Monthly < 0 {
		return errors.New("keep.daily must be at least 1")
	}
	if c.MinFreeMB < 0 {
		return errors.New("min_free_mb cannot be negative")
	}
	if (c.CopyRepo == "") != (c.CopyPassword == "") {
		return errors.New("copy_repo and copy_password_file go together")
	}
	if c.CopyPassword != "" && !filepath.IsAbs(c.CopyPassword) {
		return errors.New("copy_password_file must be an absolute path")
	}
	return nil
}

// Status is what the last run left behind, for the dashboard and the health check.
type Status struct {
	Kind     string    `json:"kind"` // backup, copy or restore-test
	At       time.Time `json:"at"`
	OK       bool      `json:"ok"`
	Snapshot string    `json:"snapshot,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	Error    string    `json:"error,omitempty"`
}

func statusPath(stateDir, kind string) string {
	return filepath.Join(stateDir, "backup", kind+".json")
}

// WriteStatus records a run's outcome atomically.
func WriteStatus(stateDir string, s Status) error {
	p := statusPath(stateDir, s.Kind)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(s, "", "  ")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// ReadStatus returns the last run of a kind, or nil if there has been none.
func ReadStatus(stateDir, kind string) (*Status, error) {
	data, err := os.ReadFile(statusPath(stateDir, kind))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s Status
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Restic runs the backup tool.
type Restic struct {
	Cfg      *ResticConfig
	StateDir string
	Run      execx.Runner
	Now      func() time.Time
}

func (r *Restic) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *Restic) restic(ctx context.Context, args ...string) (string, error) {
	base := []string{"--repo", r.Cfg.Repo, "--password-file", r.Cfg.PasswordFile, "--no-cache", "--quiet"}
	return r.Run.Run(ctx, "", r.Cfg.Restic, append(base, args...)...)
}

// unlock removes locks left by restic processes that no longer exist. A run that was killed (a
// crash, a power cut, the restore drill under a bad sandbox) leaves its lock behind and every later
// run then refuses to start. restic unlock without --remove-all never touches a live process's lock.
// Its own failure is ignored: the real command that follows reports a broken repository itself.
func (r *Restic) unlock(ctx context.Context) {
	_, _ = r.restic(ctx, "unlock")
}

// skipDirs hold things that must not be backed up: quarantined files (they may
// be malicious), the backup's own scratch space and earlier restore tests.
var skipDirs = map[string]bool{"scan": true, "backup": true, "restore-test": true, "staging": true}

// FreeBytes returns the space available to an unprivileged writer at path.
func FreeBytes(path string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// Stage copies everything worth keeping into the staging directory: every
// SQLite database through VACUUM INTO (a consistent copy while the services
// run), reports, diagnostics snapshots, the two small secret files and the
// configuration. It returns the bytes staged.
func (r *Restic) Stage() (int64, error) {
	stage := r.Cfg.Staging
	for _, p := range []string{stage, r.Cfg.PasswordFile} {
		if rel, err := filepath.Rel(r.StateDir, p); err == nil && !strings.HasPrefix(rel, "..") {
			return 0, fmt.Errorf("%s is inside the state directory; the staging area and the repository password must live elsewhere", p)
		}
	}
	if err := os.RemoveAll(stage); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(stage, 0o700); err != nil {
		return 0, err
	}
	var need int64
	var dbs, files []string
	err := filepath.WalkDir(r.StateDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(r.StateDir, p)
		if d.IsDir() {
			if skipDirs[filepath.Base(p)] && p != r.StateDir {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case strings.HasSuffix(p, ".db"):
			dbs = append(dbs, rel)
			need += info.Size()
		case strings.Contains(rel, "reports/") || strings.Contains(rel, "diag/"), filepath.Base(p) == "secret", filepath.Base(p) == "ntfy-token":
			if info.Size() < 32<<20 {
				files = append(files, rel)
				need += info.Size()
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	free, err := FreeBytes(filepath.Dir(stage))
	if err != nil {
		return 0, err
	}
	if want := uint64(need)*12/10 + uint64(r.Cfg.MinFreeMB)<<20; free < want {
		return 0, fmt.Errorf("not enough free disk space for a backup: %d MB free, %d MB needed; nothing was started", free>>20, want>>20)
	}
	for _, rel := range dbs {
		dst := filepath.Join(stage, "state", rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return 0, err
		}
		if err := vacuumInto(filepath.Join(r.StateDir, rel), dst); err != nil {
			return 0, fmt.Errorf("copying %s: %w", rel, err)
		}
	}
	for _, rel := range files {
		if err := copyFile(filepath.Join(r.StateDir, rel), filepath.Join(stage, "state", rel)); err != nil {
			return 0, fmt.Errorf("copying %s: %w", rel, err)
		}
	}
	if ents, err := os.ReadDir(r.Cfg.ConfigDir); err == nil {
		for _, e := range ents {
			if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".json") {
				if err := copyFile(filepath.Join(r.Cfg.ConfigDir, e.Name()), filepath.Join(stage, "config", e.Name())); err != nil {
					return 0, err
				}
			}
		}
	}
	return need, nil
}

func vacuumInto(src, dst string) error {
	db, err := sql.Open("sqlite", "file:"+src+"?mode=ro&_pragma=busy_timeout(10000)")
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.Exec(`VACUUM INTO ?`, dst)
	return err
}

func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o600)
}

// Backup stages the data, stores it in the repository, applies the retention
// policy and verifies a sample of what was stored. The staging directory is
// removed afterwards, success or not, and the outcome is recorded.
func (r *Restic) Backup(ctx context.Context) (err error) {
	st := Status{Kind: "backup", At: r.now()}
	defer func() {
		os.RemoveAll(r.Cfg.Staging)
		st.OK = err == nil
		if err != nil {
			st.Error = err.Error()
		}
		if werr := WriteStatus(r.StateDir, st); werr != nil && err == nil {
			err = werr
		}
	}()
	n, err := r.Stage()
	if err != nil {
		return err
	}
	st.Detail = fmt.Sprintf("%d bytes staged", n)
	r.unlock(ctx)
	out, err := r.restic(ctx, "backup", "--tag", "netshield", "--host", "netshield", "--json", r.Cfg.Staging)
	if err != nil {
		return fmt.Errorf("restic backup: %w", err)
	}
	st.Snapshot = snapshotID(out)
	if _, err := r.restic(ctx, "forget", "--tag", "netshield", "--prune",
		"--keep-daily", fmt.Sprint(r.Cfg.Keep.Daily), "--keep-weekly", fmt.Sprint(r.Cfg.Keep.Weekly), "--keep-monthly", fmt.Sprint(r.Cfg.Keep.Monthly)); err != nil {
		return fmt.Errorf("restic forget: %w", err)
	}
	if _, err := r.restic(ctx, "check", "--read-data-subset", "5%"); err != nil {
		return fmt.Errorf("restic check: %w", err)
	}
	return nil
}

// snapshotID pulls the snapshot ID out of restic's JSON progress lines.
func snapshotID(out string) string {
	for _, line := range strings.Split(out, "\n") {
		var m struct {
			Type       string `json:"message_type"`
			SnapshotID string `json:"snapshot_id"`
		}
		if json.Unmarshal([]byte(line), &m) == nil && m.Type == "summary" {
			return m.SnapshotID
		}
	}
	return ""
}

// Copy replicates new snapshots to the second repository (the weekly copy).
func (r *Restic) Copy(ctx context.Context) (err error) {
	st := Status{Kind: "copy", At: r.now()}
	defer func() {
		st.OK = err == nil
		if err != nil {
			st.Error = err.Error()
		}
		if werr := WriteStatus(r.StateDir, st); werr != nil && err == nil {
			err = werr
		}
	}()
	if r.Cfg.CopyRepo == "" {
		return errors.New("no copy_repo is configured")
	}
	r.unlock(ctx)
	_, _ = r.Run.Run(ctx, "", r.Cfg.Restic, "--repo", r.Cfg.CopyRepo, "--password-file", r.Cfg.CopyPassword, "--no-cache", "--quiet", "unlock")
	if _, err := r.Run.Run(ctx, "", r.Cfg.Restic, "--repo", r.Cfg.CopyRepo, "--password-file", r.Cfg.CopyPassword, "--no-cache", "--quiet",
		"copy", "--from-repo", r.Cfg.Repo, "--from-password-file", r.Cfg.PasswordFile, "--tag", "netshield"); err != nil {
		return fmt.Errorf("restic copy: %w", err)
	}
	if _, err := r.Run.Run(ctx, "", r.Cfg.Restic, "--repo", r.Cfg.CopyRepo, "--password-file", r.Cfg.CopyPassword, "--no-cache", "--quiet", "check", "--read-data-subset", "5%"); err != nil {
		return fmt.Errorf("check of the copy: %w", err)
	}
	return nil
}

// Restore puts the newest snapshot into target and returns the directory that
// now holds the restored state. The caller removes target when done: it holds
// secrets.
func (r *Restic) Restore(ctx context.Context, target string) (stateDir string, err error) {
	if err := os.MkdirAll(target, 0o700); err != nil {
		return "", err
	}
	r.unlock(ctx)
	if _, err := r.restic(ctx, "restore", "latest", "--tag", "netshield", "--host", "netshield", "--target", target); err != nil {
		return "", fmt.Errorf("restic restore: %w", err)
	}
	stateDir = filepath.Join(target, r.Cfg.Staging, "state")
	if _, err := os.Stat(stateDir); err != nil {
		return "", fmt.Errorf("the snapshot has no state directory: %w", err)
	}
	return stateDir, nil
}

// CheckDatabases runs SQLite's integrity check on every database under dir and
// returns how many it checked.
func CheckDatabases(dir string) (int, error) {
	n := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".db") {
			return err
		}
		db, err := sql.Open("sqlite", "file:"+p+"?mode=ro")
		if err != nil {
			return err
		}
		defer db.Close()
		var res string
		if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&res); err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(p), err)
		}
		if res != "ok" {
			return fmt.Errorf("%s failed its integrity check: %s", filepath.Base(p), res)
		}
		n++
		return nil
	})
	if err == nil && n == 0 {
		err = errors.New("the restored snapshot contains no databases")
	}
	return n, err
}
