package scan

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Errors a caller can act on.
var (
	ErrRateLimited = errors.New("too many uploads; try again in a minute")
	ErrBusy        = errors.New("scanner is busy; try again shortly")
	ErrBadState    = errors.New("scan is not in a state that allows this")
)

// Service is the scanning pipeline.
type Service struct {
	Cfg    *Config
	DB     *DB
	Dir    string // scan state directory; every file lives below it
	Clam   *Clamd
	Engine *EngineManager // nil: the engine is managed elsewhere
	Yara   *YaraScanner   // nil: YARA is off
	Now    func() time.Time

	sem      chan struct{}
	mu       sync.Mutex // serialises engine start-up
	lastUsed time.Time
	lastMu   sync.Mutex
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) path(loc, id string) string { return filepath.Join(s.Dir, loc, id) }

// Init creates the private directory layout and the concurrency limiter. A
// directory that is a symlink, or that others can enter, is an error: the
// quarantine must not be reachable from anywhere else.
func (s *Service) Init() error {
	if s.Cfg.RequireNoExec {
		if err := os.MkdirAll(s.Dir, 0o700); err != nil {
			return err
		}
		if err := checkNoExecProc(s.Dir); err != nil {
			return fmt.Errorf("refusing to start: %w", err)
		}
	}
	for _, d := range []string{"", "staging", LocClean, LocQuarantine, LocUnscanned, LocReleased, "run"} {
		p := filepath.Join(s.Dir, d)
		if err := os.MkdirAll(p, 0o700); err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return fmt.Errorf("%s is not a real directory", p)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			if err := os.Chmod(p, 0o700); err != nil {
				return err
			}
		}
	}
	s.sem = make(chan struct{}, s.Cfg.MaxConcurrent)
	if s.Yara != nil {
		if err := s.Yara.Check(context.Background()); err != nil {
			return err
		}
	}
	return nil
}

func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Scan stages, types, hashes and scans one upload. The returned record says
// what happened; a nil error does not mean the file is clean, check Verdict.
// Rejected and failed scans are recorded too.
func (s *Service) Scan(ctx context.Context, r io.Reader, name, actor string) (*Scan, error) {
	now := s.now()
	if n, err := s.DB.CountSince(now.Add(-time.Minute)); err != nil {
		return nil, err
	} else if n >= s.Cfg.RatePerMinute {
		_ = s.DB.Audit(now, actor, "rate-limited", "", map[string]int{"last_minute": n})
		return nil, ErrRateLimited
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		return nil, ErrBusy
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(s.Cfg.TimeoutSeconds)*time.Second)
	defer cancel()

	rec := &Scan{ID: newID(), Name: SafeName(name), CreatedAt: now, Location: LocNone}
	stage := s.path("staging", rec.ID)
	f, err := os.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscallNoFollow, 0o600)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	n, cerr := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, s.Cfg.MaxBytes+1))
	if err := f.Close(); err != nil && cerr == nil {
		cerr = err
	}
	rec.Size, rec.SHA256 = n, hex.EncodeToString(h.Sum(nil))
	switch {
	case cerr != nil:
		return s.reject(rec, stage, actor, "upload-failed", cerr)
	case n > s.Cfg.MaxBytes:
		return s.reject(rec, stage, actor, "too-large", nil)
	case n == 0:
		return s.reject(rec, stage, actor, "empty", nil)
	}
	head := make([]byte, 512)
	hf, err := os.Open(stage)
	if err != nil {
		return nil, err
	}
	k, _ := io.ReadFull(hf, head)
	hf.Close()
	rec.DetectedType, rec.Executable = DetectType(head[:k])
	rec.NameMismatch = Mismatch(rec.Name, rec.DetectedType, rec.Executable)
	for _, t := range s.Cfg.RejectTypes {
		if t == rec.DetectedType {
			return s.reject(rec, stage, actor, "type-blocked", nil)
		}
	}
	if err := os.Chmod(stage, 0o400); err != nil {
		return nil, err
	}
	s.touch()
	if err := s.scanFile(ctx, rec, stage); err != nil {
		return rec, err
	}
	if err := s.DB.Save(rec); err != nil {
		return rec, err
	}
	_ = s.DB.Audit(s.now(), actor, "scan", rec.ID, map[string]any{"verdict": rec.Verdict, "sha256": rec.SHA256, "size": rec.Size,
		"type": rec.DetectedType, "signature": rec.Signature, "location": rec.Location})
	return rec, nil
}

func (s *Service) touch() {
	s.lastMu.Lock()
	s.lastUsed = s.now()
	s.lastMu.Unlock()
}

// LastUsed is when the last scan started (zero if none yet).
func (s *Service) LastUsed() time.Time {
	s.lastMu.Lock()
	defer s.lastMu.Unlock()
	return s.lastUsed
}

// reject records a refused upload. Only the partial copy NetShield itself just
// wrote is removed; no scanned file is ever deleted here.
func (s *Service) reject(rec *Scan, stage, actor, reason string, cause error) (*Scan, error) {
	_ = os.Remove(stage)
	rec.Verdict, rec.Reason, rec.Location = VerdictRejected, reason, LocNone
	if err := s.DB.Save(rec); err != nil {
		return rec, err
	}
	_ = s.DB.Audit(s.now(), actor, "reject", rec.ID, map[string]any{"reason": reason, "size": rec.Size})
	return rec, cause
}

// scanFile runs the engines on the file at path and moves it to its final
// directory. A failure to scan is a verdict (error, kept unscanned), never a
// pass.
func (s *Service) scanFile(ctx context.Context, rec *Scan, path string) error {
	verdict, loc := VerdictClean, LocClean
	rec.Signature, rec.YaraMatches, rec.Reason = "", nil, ""
	if err := s.ensureEngine(ctx); err != nil {
		rec.Reason = "scanner-unavailable: " + err.Error()
		verdict, loc = VerdictError, LocUnscanned
	} else {
		if v, err := s.Clam.Version(ctx); err == nil {
			rec.Engine, rec.SigVersion = ParseVersion(v)
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		res, err := s.Clam.Scan(ctx, f)
		f.Close()
		switch {
		case err != nil && (ctx.Err() != nil || errors.Is(err, os.ErrDeadlineExceeded)):
			rec.Reason, verdict, loc = "scan-timeout", VerdictError, LocUnscanned
		case err != nil:
			rec.Reason, verdict, loc = "scan-failed: "+err.Error(), VerdictError, LocUnscanned
		case res.Found:
			rec.Signature, verdict, loc = res.Signature, VerdictInfected, LocQuarantine
		}
	}
	if s.Yara != nil && verdict != VerdictError {
		rec.YaraRules, _ = s.Yara.RulesHash()
		if m, err := s.Yara.Scan(ctx, path); err != nil {
			rec.Reason, verdict, loc = "yara-failed: "+err.Error(), VerdictError, LocUnscanned
		} else if len(m) > 0 {
			rec.YaraMatches = m
			if verdict == VerdictClean {
				verdict, loc = VerdictSuspicious, LocQuarantine
			}
		}
	}
	dst := s.path(loc, rec.ID)
	if err := os.Rename(path, dst); err != nil {
		return fmt.Errorf("move to %s: %w", loc, err)
	}
	rec.Verdict, rec.Location, rec.ScannedAt = verdict, loc, s.now()
	return nil
}

// ensureEngine makes sure clamd answers, starting it when allowed.
func (s *Service) ensureEngine(ctx context.Context) error {
	if s.Clam.Ping(ctx) == nil {
		return nil
	}
	if s.Engine == nil || !s.Cfg.Engine.Autostart {
		return errors.New("clamd is not running")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Clam.Ping(ctx) == nil {
		return nil
	}
	if err := s.Engine.Start(ctx); err != nil {
		return err
	}
	deadline := time.Now().Add(time.Duration(s.Cfg.Engine.StartSeconds) * time.Second)
	for time.Now().Before(deadline) {
		pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := s.Clam.Ping(pctx)
		cancel()
		if err == nil {
			return nil
		}
		if _, ok := s.Engine.Running(); !ok {
			return fmt.Errorf("clamd exited while loading signatures (see %s)", s.Engine.LogPath())
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return errors.New("clamd did not finish loading signatures in time")
}

// Rescan scans a stored file again (for example after a signature update) and
// moves it if the verdict changed. Released and deleted files cannot be rescanned.
func (s *Service) Rescan(ctx context.Context, id, actor string) (*Scan, error) {
	rec, err := s.DB.Get(id)
	if err != nil {
		return nil, err
	}
	if rec.Location != LocClean && rec.Location != LocQuarantine && rec.Location != LocUnscanned {
		return nil, fmt.Errorf("%w: file is %s", ErrBadState, rec.Location)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(s.Cfg.TimeoutSeconds)*time.Second)
	defer cancel()
	was := rec.Location
	if err := s.scanFile(ctx, rec, s.path(was, id)); err != nil {
		return rec, err
	}
	if err := s.DB.Save(rec); err != nil {
		return rec, err
	}
	_ = s.DB.Audit(s.now(), actor, "rescan", id, map[string]any{"verdict": rec.Verdict, "from": was, "to": rec.Location, "signature": rec.Signature})
	return rec, nil
}

// Release moves a held file out of quarantine. It needs an explicit reason and
// an actor, re-checks that the file is unchanged, and keeps it non-executable.
func (s *Service) Release(id, actor, reason string) (string, error) {
	if actor == "" || reason == "" {
		return "", errors.New("release needs an actor and a reason")
	}
	rec, err := s.DB.Get(id)
	if err != nil {
		return "", err
	}
	if rec.Location != LocQuarantine && rec.Location != LocUnscanned {
		return "", fmt.Errorf("%w: file is %s", ErrBadState, rec.Location)
	}
	src := s.path(rec.Location, id)
	if got, err := fileHash(src); err != nil {
		return "", err
	} else if got != rec.SHA256 {
		_ = s.DB.Audit(s.now(), actor, "release-refused-hash-mismatch", id, map[string]string{"expected": rec.SHA256, "got": got})
		return "", errors.New("the stored file no longer matches its recorded hash; refusing to release it")
	}
	dst := s.path(LocReleased, id)
	if err := os.Rename(src, dst); err != nil {
		return "", err
	}
	if err := os.Chmod(dst, 0o400); err != nil {
		return "", err
	}
	now := s.now()
	rec.Location, rec.ReleasedAt, rec.ReleasedBy, rec.ReleaseReason = LocReleased, now, actor, reason
	if err := s.DB.Save(rec); err != nil {
		return "", err
	}
	return dst, s.DB.Audit(now, actor, "release", id, map[string]string{"reason": reason, "verdict": rec.Verdict})
}

// Delete removes a stored file. Only an explicit call does this.
func (s *Service) Delete(id, actor, reason string) error {
	if actor == "" || reason == "" {
		return errors.New("delete needs an actor and a reason")
	}
	rec, err := s.DB.Get(id)
	if err != nil {
		return err
	}
	switch rec.Location {
	case LocClean, LocQuarantine, LocUnscanned, LocReleased:
	default:
		return fmt.Errorf("%w: file is %s", ErrBadState, rec.Location)
	}
	if err := os.Remove(s.path(rec.Location, id)); err != nil {
		return err
	}
	was := rec.Location
	rec.Location = LocDeleted
	if err := s.DB.Save(rec); err != nil {
		return err
	}
	return s.DB.Audit(s.now(), actor, "delete", id, map[string]string{"reason": reason, "was": was})
}

func fileHash(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
