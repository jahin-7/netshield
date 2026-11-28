package api

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/jahin-7/netshield/internal/backup"
	"github.com/jahin-7/netshield/internal/execx"
	"github.com/jahin-7/netshield/internal/report"
)

func (b *Backend) restic() (*backup.Restic, error) {
	if !b.backupConfigured() {
		return nil, ErrNotConfigured
	}
	cfg, err := backup.LoadResticConfig(b.BackupPath)
	if err != nil {
		return nil, err
	}
	run := b.Run
	if run == nil {
		run = execx.OS{}
	}
	return &backup.Restic{Cfg: cfg, StateDir: b.StateDir, Run: run, Now: b.Now}, nil
}

// RunBackup takes the nightly encrypted backup.
func (b *Backend) RunBackup(ctx context.Context) error {
	r, err := b.restic()
	if err != nil {
		return err
	}
	return r.Backup(ctx)
}

// RunBackupCopy takes the weekly copy to the second repository.
func (b *Backend) RunBackupCopy(ctx context.Context) error {
	r, err := b.restic()
	if err != nil {
		return err
	}
	return r.Copy(ctx)
}

// RestoreTest restores the newest backup into a scratch directory, checks every
// database in it, and builds a report from the restored data alone. The
// scratch copy (it holds secrets) is removed afterwards and the result is
// recorded.
func (b *Backend) RestoreTest(ctx context.Context) (err error) {
	r, err := b.restic()
	if err != nil {
		return err
	}
	st := backup.Status{Kind: "restore-test", At: b.now()}
	scratch := filepath.Join(b.StateDir, "restore-test")
	defer func() {
		os.RemoveAll(scratch)
		st.OK = err == nil
		if err != nil {
			st.Error = err.Error()
		}
		if werr := backup.WriteStatus(b.StateDir, st); werr != nil && err == nil {
			err = werr
		}
	}()
	if err := os.RemoveAll(scratch); err != nil {
		return err
	}
	dir, err := r.Restore(ctx, scratch)
	if err != nil {
		return err
	}
	n, err := backup.CheckDatabases(dir)
	if err != nil {
		return err
	}
	restored := *b
	restored.StateDir = dir
	now := b.now()
	id, rep, err := restored.GenerateReport(report.DailyOps, now.Add(-26*time.Hour), now.Add(-2*time.Hour), "", "")
	if err != nil {
		return fmt.Errorf("a report could not be regenerated from the restored data: %w", err)
	}
	st.Detail = fmt.Sprintf("%d databases passed their integrity check; report %s regenerated from the restored data with %d coverage lines", n, id, len(rep.Coverage))
	return nil
}

func (s *Server) storageRoutes() {
	s.mux.HandleFunc("GET /api/v1/storage", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		out := map[string]any{"as_of": s.Backend.now()}
		if d, err := s.Backend.Disk(); err != nil {
			out["disk_error"] = err.Error()
		} else {
			out["disk"] = d
		}
		if h, err := s.Backend.Backups(); err != nil {
			out["backup_error"] = err.Error()
		} else if h != nil {
			out["backups"] = h
		}
		writeJSON(w, 200, out)
	}))
}
