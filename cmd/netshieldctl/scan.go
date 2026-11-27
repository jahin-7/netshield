package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jahin-7/netshield/internal/scan"
)

const scanUsage = `usage: scan status
       scan engine start|stop|status
       scan file PATH [--name NAME] [--actor NAME]     (scan one file; exits 1 unless it is clean)
       scan serve                                       (loopback upload endpoint, bearer token)
       scan token                                       (print the token file path, creating it if needed)
       scan list [--verdict V] [--limit N] | show ID | rescan ID
       scan release ID --reason TEXT [--actor NAME]    (explicit approval to take a file out of quarantine)
       scan delete ID --reason TEXT [--actor NAME]     (explicit; nothing is ever deleted automatically)
       scan audit [--n N] [--id ID]`

type scanEnv struct {
	svc *scan.Service
	eng *scan.EngineManager
	db  *scan.DB
	dir string
}

func (a *app) scanOpen() (*scanEnv, error) {
	cfg, err := scan.LoadConfig(a.scanPath)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(a.stateDir, "scan")
	if cfg.DataDir != "" {
		dir = cfg.DataDir
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	db, err := scan.OpenDB(filepath.Join(dir, "scan.db"))
	if err != nil {
		return nil, err
	}
	if u, err := user.Current(); err == nil {
		db.OSUser = fmt.Sprintf("%s(%s)", u.Username, u.Uid)
	}
	eng := &scan.EngineManager{Run: a.run, Dir: dir, Binary: cfg.Engine.Binary, DatabaseDir: cfg.Engine.DatabaseDir, MaxBytes: cfg.MaxBytes}
	svc := &scan.Service{Cfg: cfg, DB: db, Dir: dir, Clam: &scan.Clamd{Network: "unix", Address: eng.Socket()}, Engine: eng}
	if y := cfg.Yara; y != nil {
		svc.Yara = &scan.YaraScanner{Run: a.run, Binary: y.Binary, Rules: y.Rules, SHA256: y.SHA256}
	}
	if err := svc.Init(); err != nil {
		db.Close()
		return nil, err
	}
	return &scanEnv{svc: svc, eng: eng, db: db, dir: dir}, nil
}

func (a *app) fileScan(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(scanUsage)
	}
	env, err := a.scanOpen()
	if err != nil {
		return err
	}
	defer env.db.Close()
	rest := args[1:]
	enc := func(v any) error {
		e := json.NewEncoder(a.out)
		e.SetIndent("", "  ")
		return e.Encode(v)
	}
	switch args[0] {
	case "status":
		return a.scanStatus(ctx, env)
	case "engine":
		return a.scanEngine(ctx, env, rest)
	case "file":
		return a.scanFile(ctx, env, rest, enc)
	case "serve":
		return a.scanServe(ctx, env)
	case "token":
		p, err := scanToken(env.dir)
		if err != nil {
			return err
		}
		fmt.Fprintln(a.out, p)
		return nil
	case "list":
		fs := flag.NewFlagSet("scan list", flag.ContinueOnError)
		verdict := fs.String("verdict", "", "only this verdict")
		limit := fs.Int("limit", 50, "most recent N")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		list, err := env.db.List(*limit, *verdict)
		if err != nil {
			return err
		}
		if list == nil {
			list = []scan.Scan{}
		}
		return enc(list)
	case "show":
		if len(rest) != 1 {
			return errors.New(scanUsage)
		}
		s, err := env.db.Get(rest[0])
		if err != nil {
			return err
		}
		return enc(s)
	case "rescan":
		if len(rest) != 1 {
			return errors.New(scanUsage)
		}
		s, err := env.svc.Rescan(ctx, rest[0], defaultActor())
		if s != nil {
			_ = enc(s)
		}
		return err
	case "release", "delete":
		return a.scanDecide(env, args[0], rest)
	case "audit":
		fs := flag.NewFlagSet("scan audit", flag.ContinueOnError)
		n := fs.Int("n", 20, "entries")
		id := fs.String("id", "", "only this scan id")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		log, err := env.db.AuditLog(*n, *id)
		if err != nil {
			return err
		}
		for _, e := range log {
			fmt.Fprintf(a.out, "%s  %-10s %-26s %s os=%s %s\n", e.Time.Format(time.RFC3339), e.Actor, e.Event, e.ScanID, e.OSUser, e.Detail)
		}
		return nil
	}
	return errors.New(scanUsage)
}

func (a *app) scanStatus(ctx context.Context, env *scanEnv) error {
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := env.svc.Clam.Ping(pctx); err != nil {
		fmt.Fprintln(a.out, "engine: stopped (it starts on demand when a scan needs it)")
	} else {
		v, _ := env.svc.Clam.Version(pctx)
		fmt.Fprintf(a.out, "engine: running, %s\n", v)
	}
	if y := env.svc.Yara; y != nil {
		h, _ := y.RulesHash()
		fmt.Fprintf(a.out, "yara: on, rules sha256 %s (pinned)\n", h)
	} else {
		fmt.Fprintln(a.out, "yara: off")
	}
	counts, err := env.db.Counts()
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, "scans: %v\n", counts)
	fmt.Fprintf(a.out, "limits: %d bytes per file, %d uploads/min, %ds per scan, %d at once\n",
		env.svc.Cfg.MaxBytes, env.svc.Cfg.RatePerMinute, env.svc.Cfg.TimeoutSeconds, env.svc.Cfg.MaxConcurrent)
	for _, d := range []string{scan.LocQuarantine, scan.LocUnscanned} {
		if ents, _ := os.ReadDir(filepath.Join(env.dir, d)); len(ents) > 0 {
			fmt.Fprintf(a.out, "held in %s: %d file(s) awaiting review\n", d, len(ents))
		}
	}
	return nil
}

func (a *app) scanEngine(ctx context.Context, env *scanEnv, args []string) error {
	if len(args) != 1 {
		return errors.New(scanUsage)
	}
	switch args[0] {
	case "start":
		if err := env.eng.Start(ctx); err != nil {
			return err
		}
		fmt.Fprintln(a.out, "clamd started; loading signatures (this can take a minute with the full database)")
		return nil
	case "stop":
		return env.eng.Stop()
	case "status":
		if pid, ok := env.eng.Running(); ok {
			fmt.Fprintf(a.out, "clamd running (pid %d)\n", pid)
		} else {
			fmt.Fprintln(a.out, "clamd not running")
		}
		return nil
	}
	return errors.New(scanUsage)
}

func (a *app) scanFile(ctx context.Context, env *scanEnv, args []string, enc func(any) error) error {
	if len(args) == 0 {
		return errors.New(scanUsage)
	}
	path := args[0]
	fs := flag.NewFlagSet("scan file", flag.ContinueOnError)
	name := fs.String("name", "", "name to record (default: the file's name)")
	actor := fs.String("actor", defaultActor(), "who is scanning")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if *name == "" {
		*name = filepath.Base(path)
	}
	rec, err := env.svc.Scan(ctx, f, *name, *actor)
	if rec != nil {
		if e := enc(rec); e != nil {
			return e
		}
	}
	if err != nil {
		return err
	}
	if rec.Verdict != scan.VerdictClean {
		return fmt.Errorf("verdict: %s", rec.Verdict)
	}
	return nil
}

func (a *app) scanDecide(env *scanEnv, cmd string, args []string) error {
	if len(args) == 0 {
		return errors.New(scanUsage)
	}
	id := args[0]
	fs := flag.NewFlagSet("scan "+cmd, flag.ContinueOnError)
	reason := fs.String("reason", "", "why (required)")
	actor := fs.String("actor", defaultActor(), "who is approving")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if cmd == "delete" {
		if err := env.svc.Delete(id, *actor, *reason); err != nil {
			return err
		}
		fmt.Fprintf(a.out, "scan %s deleted\n", id)
		return nil
	}
	dst, err := env.svc.Release(id, *actor, *reason)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, "released to %s (read-only, not executable); you are responsible for it from here\n", dst)
	return nil
}

func scanToken(dir string) (string, error) {
	p := filepath.Join(dir, "token")
	if _, err := os.Stat(p); err == nil {
		return p, nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return p, os.WriteFile(p, []byte(hex.EncodeToString(b)+"\n"), 0o600)
}

func (a *app) scanServe(ctx context.Context, env *scanEnv) error {
	if env.svc.Cfg.Listen == "" {
		return errors.New("listen is not set in the scan configuration")
	}
	tp, err := scanToken(env.dir)
	if err != nil {
		return err
	}
	tok, err := os.ReadFile(tp)
	if err != nil {
		return err
	}
	srv := (&scan.Server{Svc: env.svc, Token: strings.TrimSpace(string(tok))}).HTTPServer(env.svc.Cfg.Listen)
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	go env.svc.IdleStop(ctx)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	fmt.Fprintf(a.out, "listening on http://%s (token in %s)\n", srv.Addr, tp)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
