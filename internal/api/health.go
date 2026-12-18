package api

import (
	"fmt"
	"github.com/jahin-7/netshield/internal/dnsfilter"
	"github.com/jahin-7/netshield/internal/ids"
	"strings"
	"syscall"
	"time"

	"github.com/jahin-7/netshield/internal/backup"
	"github.com/jahin-7/netshield/internal/notify"
)

// Disk and backup thresholds. They are fixed for now; phase 11 makes them
// configuration.
const (
	diskWarnPct      = 15.0
	diskCritPct      = 5.0
	diskWarnMB       = 2048
	diskCritMB       = 512
	backupStaleAfter = 36 * time.Hour
)

// DiskHealth is the free space on the filesystem that holds the state directory.
type DiskHealth struct {
	FreeMB  int64   `json:"free_mb"`
	TotalMB int64   `json:"total_mb"`
	FreePct float64 `json:"free_pct"`
	Level   string  `json:"level"` // ok, warn or critical
}

func osDiskFree(path string) (avail, total uint64, err error) {
	var st syscall.Statfs_t
	if err = syscall.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	return st.Bavail * uint64(st.Bsize), st.Blocks * uint64(st.Bsize), nil
}

// Disk measures the state directory's filesystem.
func (b *Backend) Disk() (*DiskHealth, error) {
	f := b.DiskFree
	if f == nil {
		f = osDiskFree
	}
	avail, total, err := f(b.StateDir)
	if err != nil {
		return nil, err
	}
	if total == 0 {
		return nil, fmt.Errorf("the filesystem reports no size")
	}
	d := &DiskHealth{FreeMB: int64(avail >> 20), TotalMB: int64(total >> 20), FreePct: float64(avail) / float64(total) * 100, Level: "ok"}
	switch {
	case d.FreePct < diskCritPct || d.FreeMB < diskCritMB:
		d.Level = "critical"
	case d.FreePct < diskWarnPct || d.FreeMB < diskWarnMB:
		d.Level = "warn"
	}
	return d, nil
}

// backupConfigured says whether this machine is set up for backups at all.
func (b *Backend) backupConfigured() bool { return b.BackupPath != "" && has(b.BackupPath) }

// BackupHealth is the last backup, copy and restore test.
type BackupHealth struct {
	Backup      *backup.Status `json:"backup"`
	Copy        *backup.Status `json:"copy,omitempty"`
	RestoreTest *backup.Status `json:"restore_test,omitempty"`
	Stale       bool           `json:"stale"`
}

// Backups reads the recorded outcomes. It returns nil when backups are not set up.
func (b *Backend) Backups() (*BackupHealth, error) {
	if !b.backupConfigured() {
		return nil, nil
	}
	h := &BackupHealth{}
	var err error
	if h.Backup, err = backup.ReadStatus(b.StateDir, "backup"); err != nil {
		return nil, err
	}
	if h.Copy, err = backup.ReadStatus(b.StateDir, "copy"); err != nil {
		return nil, err
	}
	if h.RestoreTest, err = backup.ReadStatus(b.StateDir, "restore-test"); err != nil {
		return nil, err
	}
	h.Stale = h.Backup == nil || b.now().Sub(h.Backup.At) > backupStaleAfter
	return h, nil
}

// healthProtections adds disk and backup state to the overview.
func (b *Backend) healthProtections() []Protection {
	var out []Protection
	if d, err := b.Disk(); err != nil {
		out = append(out, Protection{Name: "Disk space", State: "unknown", Detail: err.Error()})
	} else {
		p := Protection{Name: "Disk space", State: "ok", Detail: fmt.Sprintf("%d MB free (%.0f%%)", d.FreeMB, d.FreePct)}
		if d.Level != "ok" {
			p.State = "degraded"
		}
		out = append(out, p)
	}
	out = append(out, b.checkProtections()...)
	out = append(out, b.feedProtections()...)
	h, err := b.Backups()
	switch {
	case err != nil:
		out = append(out, Protection{Name: "Backups", State: "unknown", Detail: err.Error()})
	case h == nil:
	case h.Backup == nil:
		out = append(out, Protection{Name: "Backups", State: "degraded", Detail: "no backup has run yet"})
	case !h.Backup.OK:
		out = append(out, Protection{Name: "Backups", State: "degraded", Detail: "the last backup failed: " + h.Backup.Error})
	case h.Stale:
		out = append(out, Protection{Name: "Backups", State: "degraded", Detail: "the last good backup is older than 36 hours"})
	default:
		out = append(out, Protection{Name: "Backups", State: "ok", Detail: "last backup " + h.Backup.At.Format(time.RFC3339)})
	}
	return out
}

// healthAlerts turns bad disk or backup state into alerts. The reference
// carries the day, so a condition that persists alerts once a day, not once a minute.
func (b *Backend) healthAlerts() []notify.Alert {
	var out []notify.Alert
	day := b.now().Format("20060102")
	if d, err := b.Disk(); err == nil && d.Level != "ok" {
		sev, title := "high", "The server is running low on disk space."
		if d.Level == "critical" {
			sev, title = "critical", "The server is almost out of disk space."
		}
		out = append(out, notify.Alert{Ref: "disk:" + d.Level + ":" + day, Key: "disk", Severity: sev, Source: "health", Title: title})
	}
	if p := b.checkProtections(); p[0].State != "ok" || p[1].State != "ok" {
		out = append(out, notify.Alert{Ref: "config:" + day, Key: "config", Severity: "high", Source: "health", Title: "A configuration or secret-file check is failing."})
	}
	if d, r := b.feedProblems(); len(d)+len(r) > 0 {
		out = append(out, notify.Alert{Ref: "feeds:" + day, Key: "feeds", Severity: "high", Source: "health", Title: "A DNS feed or IDS rule update is stale or failing."})
	}
	if h, err := b.Backups(); err == nil && h != nil {
		switch {
		case h.Backup != nil && !h.Backup.OK:
			out = append(out, notify.Alert{Ref: "backup:failed:" + h.Backup.At.Format("20060102T1504"), Key: "backup", Severity: "high", Source: "health", Title: "The last backup failed."})
		case h.Stale:
			out = append(out, notify.Alert{Ref: "backup:stale:" + day, Key: "backup", Severity: "high", Source: "health", Title: "No recent backup exists."})
		}
		if h.RestoreTest != nil && !h.RestoreTest.OK {
			out = append(out, notify.Alert{Ref: "restore:failed:" + h.RestoreTest.At.Format("20060102T1504"), Key: "backup", Severity: "high", Source: "health", Title: "The backup restore test failed."})
		}
	}
	return out
}

// checkProtections turns the configuration and permission checks into Overview lines: one for the
// configuration files, one for the permissions that protect the secrets. They only report; a bad file
// never stops a service, because a typo in one optional file must not take the dashboard down.
func (b *Backend) checkProtections() []Protection {
	line := func(name string, cs []Check) Protection {
		var bad []string
		for _, c := range cs {
			if c.State == "bad" {
				bad = append(bad, c.Name)
			}
		}
		if len(bad) == 0 {
			return Protection{Name: name, State: "ok", Detail: "all checks pass"}
		}
		return Protection{Name: name, State: "degraded", Detail: "failing: " + strings.Join(bad, ", ") + " (run netshieldd doctor)"}
	}
	return []Protection{line("Configuration files", b.ConfigChecks()), line("Secret file permissions", b.Doctor())}
}

// feedProblems lists the DNS feeds and IDS rule sources that are stale, missing or whose latest update
// failed. It reads only the metadata the updaters already record, and returns nothing on a machine where
// DNS protection or the IDS is not configured: there is nothing to be stale there.
func (b *Backend) feedProblems() (dns, rules []string) {
	if has(b.DNSPath) {
		if c, err := dnsfilter.LoadConfig(b.DNSPath); err == nil && len(c.Feeds) > 0 {
			if sts, err := (dnsfilter.Store{Dir: b.path("dns")}).Status(c, b.now()); err == nil {
				for _, s := range sts {
					if s.State != "fresh" {
						dns = append(dns, s.Name+" ("+s.State+")")
					}
				}
			}
		}
	}
	if has(b.IDSPath) {
		if c, err := ids.LoadConfig(b.IDSPath); err == nil && len(c.RuleSources) > 0 {
			if sts, err := (ids.RuleStore{Dir: b.path("ids")}).Status(c, b.now()); err == nil {
				for _, s := range sts {
					if s.State != "fresh" {
						rules = append(rules, s.Name+" ("+s.State+")")
					}
				}
			}
		}
	}
	return dns, rules
}

func (b *Backend) feedProtections() []Protection {
	dns, rules := b.feedProblems()
	var out []Protection
	add := func(name string, bad []string, configured bool) {
		switch {
		case !configured:
		case len(bad) == 0:
			out = append(out, Protection{Name: name, State: "ok", Detail: "all sources are fresh"})
		default:
			out = append(out, Protection{Name: name, State: "degraded", Detail: strings.Join(bad, ", ")})
		}
	}
	add("DNS feeds", dns, has(b.DNSPath))
	add("IDS rules", rules, has(b.IDSPath))
	return out
}
