package api

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jahin-7/netshield/internal/backup"
	"github.com/jahin-7/netshield/internal/config"
	"github.com/jahin-7/netshield/internal/corr"
	"github.com/jahin-7/netshield/internal/diag"
	"github.com/jahin-7/netshield/internal/dnsfilter"
	"github.com/jahin-7/netshield/internal/endpoint"
	"github.com/jahin-7/netshield/internal/ids"
	"github.com/jahin-7/netshield/internal/notify"
	"github.com/jahin-7/netshield/internal/response"
	"github.com/jahin-7/netshield/internal/scan"
)

// Check is one line of a configuration or permission check.
type Check struct {
	Name   string `json:"name"`
	State  string `json:"state"` // ok, not-configured, bad
	Detail string `json:"detail"`
}

// Bad reports whether any check failed. A file that is not there is "not-configured", not a failure: a
// server that is not a gateway has no gateway configuration, and that is a normal state.
func Bad(cs []Check) bool {
	for _, c := range cs {
		if c.State == "bad" {
			return true
		}
	}
	return false
}

type cfgFile struct {
	name, path string
	load       func(string) error
}

func (b *Backend) configFiles() []cfgFile {
	w := func(f func(string) error) func(string) error { return f }
	return []cfgFile{
		{"gateway", b.Gateway, w(func(p string) error { _, e := config.Load(p); return e })},
		{"response", b.RespPath, w(func(p string) error { _, e := response.LoadConfig(p); return e })},
		{"scan", b.ScanPath, w(func(p string) error { _, e := scan.LoadConfig(p); return e })},
		{"endpoint", b.EndpointPath, w(func(p string) error { _, e := endpoint.LoadConfig(p); return e })},
		{"ids", b.IDSPath, w(func(p string) error { _, e := ids.LoadConfig(p); return e })},
		{"corr", b.CorrPath, w(func(p string) error { _, e := corr.LoadConfig(p); return e })},
		{"dns", b.DNSPath, w(func(p string) error { _, e := dnsfilter.LoadConfig(p); return e })},
		{"diag", b.DiagPath, w(func(p string) error { _, e := diag.LoadConfig(p); return e })},
		{"notify", b.NotifyPath, w(func(p string) error { _, e := notify.LoadConfig(p); return e })},
		{"backup", b.BackupPath, w(func(p string) error { _, e := backup.LoadResticConfig(p); return e })},
	}
}

// ConfigChecks loads every configuration file through the same validator the service uses, so a bad file is
// found before a restart rather than by a crash loop. Nothing is changed.
func (b *Backend) ConfigChecks() []Check {
	var out []Check
	for _, f := range b.configFiles() {
		switch {
		case f.path == "":
			out = append(out, Check{f.name, "not-configured", "no path given"})
		default:
			if _, err := os.Stat(f.path); errors.Is(err, fs.ErrNotExist) {
				out = append(out, Check{f.name, "not-configured", f.path + " does not exist"})
				continue
			}
			if err := f.load(f.path); err != nil {
				out = append(out, Check{f.name, "bad", f.path + ": " + err.Error()})
			} else {
				out = append(out, Check{f.name, "ok", f.path})
			}
		}
	}
	return out
}

// secretFiles lists the secret files named by the configuration that is present and valid.
func (b *Backend) secretFiles() map[string]string {
	s := map[string]string{}
	if has(b.NotifyPath) {
		if c, err := notify.LoadConfig(b.NotifyPath); err == nil && c.NTFY.TokenFile != "" {
			s["ntfy token"] = c.NTFY.TokenFile
		}
	}
	if has(b.BackupPath) {
		if c, err := backup.LoadResticConfig(b.BackupPath); err == nil {
			s["restic password"] = c.PasswordFile
			if c.CopyPassword != "" {
				s["restic copy password"] = c.CopyPassword
			}
		}
	}
	if has(b.EndpointPath) {
		if c, err := endpoint.LoadConfig(b.EndpointPath); err == nil && c.SecretFile != "" {
			s["endpoint secret"] = c.SecretFile
		}
	}
	return s
}

// Doctor checks the file permissions that protect the secrets: the state directory must be private, no
// configuration file may be readable by every user, and every secret file must be unreadable by group and
// others. It also reports plaintext left behind by an interrupted backup.
func (b *Backend) Doctor() []Check {
	var out []Check
	mode := func(p string) (fs.FileMode, error) {
		st, err := os.Stat(p)
		if err != nil {
			return 0, err
		}
		return st.Mode().Perm(), nil
	}
	if m, err := mode(b.StateDir); err != nil {
		out = append(out, Check{"state directory", "bad", err.Error()})
	} else if m&0o077 != 0 {
		out = append(out, Check{"state directory", "bad", fmt.Sprintf("mode %04o: group or others can read the databases", m)})
	} else {
		out = append(out, Check{"state directory", "ok", fmt.Sprintf("mode %04o", m)})
	}
	for _, f := range b.configFiles() {
		if f.path == "" || !has(f.path) {
			continue
		}
		if m, err := mode(f.path); err != nil {
			out = append(out, Check{f.name + " configuration", "bad", err.Error()})
		} else if m&0o007 != 0 {
			out = append(out, Check{f.name + " configuration", "bad", fmt.Sprintf("mode %04o: every user can read it", m)})
		} else {
			out = append(out, Check{f.name + " configuration", "ok", fmt.Sprintf("mode %04o", m)})
		}
	}
	sf := b.secretFiles()
	names := make([]string, 0, len(sf))
	for n := range sf {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p := sf[n]
		m, err := mode(p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			out = append(out, Check{n, "bad", p + " is named in the configuration but does not exist"})
		case err != nil:
			out = append(out, Check{n, "bad", err.Error()})
		case m&0o077 != 0:
			out = append(out, Check{n, "bad", fmt.Sprintf("%s has mode %04o: group or others can read it", p, m)})
		default:
			out = append(out, Check{n, "ok", fmt.Sprintf("mode %04o", m)})
		}
	}
	out = append(out, b.databaseChecks()...)
	if has(b.BackupPath) {
		if c, err := backup.LoadResticConfig(b.BackupPath); err == nil {
			if _, err := os.Stat(c.Staging); err == nil {
				out = append(out, Check{"backup staging", "bad", c.Staging + " exists: a backup was interrupted and plaintext copies of the databases are still there"})
			} else {
				out = append(out, Check{"backup staging", "ok", "no plaintext left behind"})
			}
		}
	}
	return out
}

// databaseChecks walks the state directory and reports any database or journal that group or others
// can read, and any directory the service cannot read (a leftover owned by another account).
func (b *Backend) databaseChecks() []Check {
	var loose, foreign []string
	n := 0
	_ = filepath.WalkDir(b.StateDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p != b.StateDir {
				foreign = append(foreign, p)
			}
			return fs.SkipDir
		}
		if d.IsDir() || !(strings.HasSuffix(p, ".db") || strings.HasSuffix(p, ".db-journal")) {
			return nil
		}
		n++
		if st, err := d.Info(); err == nil && st.Mode().Perm()&0o077 != 0 {
			loose = append(loose, fmt.Sprintf("%s (%04o)", p, st.Mode().Perm()))
		}
		return nil
	})
	var out []Check
	switch {
	case len(loose) > 0:
		out = append(out, Check{"database files", "bad", "group or others can read: " + strings.Join(loose, ", ") + "; restarting the service tightens them"})
	default:
		out = append(out, Check{"database files", "ok", fmt.Sprintf("%d private", n)})
	}
	if len(foreign) > 0 {
		out = append(out, Check{"state directory contents", "bad", "the service cannot read " + strings.Join(foreign, ", ") + ": owned by another account"})
	}
	return out
}
