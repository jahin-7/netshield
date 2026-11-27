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

	"github.com/jahin-7/netshield/internal/devices"
	"github.com/jahin-7/netshield/internal/endpoint"
)

const endpointUsage = `usage: endpoint status | agents | events [--device MAC|IP] [--agent ID] [--limit N]
       endpoint serve                 (webhook receiver for the Wazuh integration + manager API polling)
       endpoint ingest FILE           (read a Wazuh alerts.json; remembers its position)
       endpoint sync                  (read the agent list from the manager API, read-only)
       endpoint secret                (print the shared-secret file path, creating it if needed)
       endpoint approve AGENT_ID --device MAC --by NAME --note TEXT   (the device owner's consent; nothing is stored before this)
       endpoint revoke AGENT_ID --by NAME --reason TEXT
       endpoint audit [--n N]`

type endpointEnv struct {
	svc *endpoint.Service
	db  *endpoint.DB
	dir string
}

func (a *app) endpointOpen() (*endpointEnv, error) {
	cfg, err := endpoint.LoadConfig(a.endpointPath)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(a.stateDir, "endpoint")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	db, err := endpoint.OpenDB(filepath.Join(dir, "endpoint.db"))
	if err != nil {
		return nil, err
	}
	if u, err := user.Current(); err == nil {
		db.OSUser = fmt.Sprintf("%s(%s)", u.Username, u.Uid)
	}
	svc := &endpoint.Service{Cfg: cfg, DB: db, Device: func(mac string) (*endpoint.DeviceInfo, bool) {
		mac, err := devices.NormalizeMAC(mac)
		if err != nil {
			return nil, false
		}
		st, err := a.openStore()
		if err != nil {
			return nil, false
		}
		defer st.Close()
		list, err := st.List()
		if err != nil {
			return nil, false
		}
		for _, d := range list {
			if d.MAC == mac {
				name := d.DisplayName
				if name == "" {
					name = d.Hostname
				}
				return &endpoint.DeviceInfo{MAC: d.MAC, IP: d.IP, Name: name, Group: d.Group}, true
			}
		}
		return nil, false
	}}
	return &endpointEnv{svc: svc, db: db, dir: dir}, nil
}

func secretFile(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(hex.EncodeToString(b)+"\n"), 0o600)
}

func readSecret(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable by others (mode %o); run chmod 600", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := strings.TrimSpace(string(b))
	if len(s) < 32 {
		return nil, fmt.Errorf("%s holds a secret shorter than 32 characters", path)
	}
	return []byte(s), nil
}

func (a *app) endpointCmd(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(endpointUsage)
	}
	env, err := a.endpointOpen()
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
		return a.endpointStatus(env)
	case "agents":
		list, err := env.svc.Agents()
		if err != nil {
			return err
		}
		return enc(list)
	case "events":
		fs := flag.NewFlagSet("endpoint events", flag.ContinueOnError)
		dev := fs.String("device", "", "only events from the agent mapped to this device (MAC or IP)")
		ag := fs.String("agent", "", "only this agent id")
		limit := fs.Int("limit", 50, "most recent N")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		evs, err := env.svc.Events(*dev, *ag, *limit)
		if err != nil {
			return err
		}
		if evs == nil {
			evs = []endpoint.EventView{}
		}
		return enc(evs)
	case "secret":
		if err := secretFile(env.svc.Cfg.SecretFile); err != nil {
			return err
		}
		fmt.Fprintln(a.out, env.svc.Cfg.SecretFile)
		return nil
	case "ingest":
		if len(rest) != 1 {
			return errors.New(endpointUsage)
		}
		st, n, err := env.svc.IngestFile(ctx, rest[0])
		fmt.Fprintf(a.out, "read %d lines, stored %d events\n", n, st)
		return err
	case "sync":
		api, err := a.endpointAPI(env)
		if err != nil {
			return err
		}
		n, err := env.svc.SyncAPI(ctx, api)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.out, "manager reports %d agents\n", n)
		return nil
	case "approve":
		return a.endpointApprove(env, rest)
	case "revoke":
		if len(rest) == 0 {
			return errors.New(endpointUsage)
		}
		fs := flag.NewFlagSet("endpoint revoke", flag.ContinueOnError)
		by := fs.String("by", defaultActor(), "who")
		reason := fs.String("reason", "", "why (required)")
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		if err := env.svc.Revoke(rest[0], *by, *reason); err != nil {
			return err
		}
		fmt.Fprintf(a.out, "agent %s revoked; its new alerts are dropped\n", rest[0])
		return nil
	case "audit":
		fs := flag.NewFlagSet("endpoint audit", flag.ContinueOnError)
		n := fs.Int("n", 20, "entries")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		log, err := env.db.AuditLog(*n)
		if err != nil {
			return err
		}
		for _, e := range log {
			fmt.Fprintf(a.out, "%s  %-10s %-24s agent=%s os=%s %s\n", e.Time.Format(time.RFC3339), e.Actor, e.Event, e.AgentID, e.OSUser, e.Detail)
		}
		return nil
	case "serve":
		return a.endpointServe(ctx, env)
	}
	return errors.New(endpointUsage)
}

func (a *app) endpointApprove(env *endpointEnv, args []string) error {
	if len(args) == 0 {
		return errors.New(endpointUsage)
	}
	fs := flag.NewFlagSet("endpoint approve", flag.ContinueOnError)
	dev := fs.String("device", "", "MAC address of the NetShield device this agent runs on (required)")
	by := fs.String("by", "", "who approves (required)")
	note := fs.String("note", "", "record of the device owner's consent (required)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	mac, err := devices.NormalizeMAC(*dev)
	if err != nil {
		return fmt.Errorf("--device: %w", err)
	}
	if err := env.svc.Approve(args[0], mac, *by, *note); err != nil {
		return err
	}
	fmt.Fprintf(a.out, "agent %s approved and mapped to %s; its security events are now stored\n", args[0], mac)
	return nil
}

func (a *app) endpointAPI(env *endpointEnv) (*endpoint.ManagerAPI, error) {
	if env.svc.Cfg.API == nil {
		return nil, errors.New("manager_api is not configured")
	}
	return endpoint.NewManagerAPI(env.svc.Cfg.API)
}

func (a *app) endpointStatus(env *endpointEnv) error {
	agents, err := env.svc.Agents()
	if err != nil {
		return err
	}
	counts := map[string]int{}
	for _, ag := range agents {
		counts[ag.Health]++
	}
	fmt.Fprintf(a.out, "agents: %d %v\n", len(agents), counts)
	for _, ag := range agents {
		dev := "(not mapped)"
		if ag.Device != nil {
			dev = fmt.Sprintf("%s %s", ag.Device.IP, ag.Device.Name)
		}
		fmt.Fprintf(a.out, "  %s %-16s %-17s -> %s\n", ag.ID, ag.Name, ag.Health, dev)
	}
	c, err := env.db.Counters()
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, "counters: %v\n", c)
	if env.svc.Cfg.API == nil {
		fmt.Fprintln(a.out, "manager API: not configured, so quiet agents cannot be told apart from stale ones by keepalive")
	}
	fmt.Fprintln(a.out, "response commands: none exist in this adapter (manager API access is read-only)")
	return nil
}

func (a *app) endpointServe(ctx context.Context, env *endpointEnv) error {
	cfg := env.svc.Cfg
	if cfg.Listen == "" {
		return errors.New("listen is not set in the endpoint configuration")
	}
	if err := secretFile(cfg.SecretFile); err != nil {
		return err
	}
	secret, err := readSecret(cfg.SecretFile)
	if err != nil {
		return err
	}
	srv := (&endpoint.Receiver{Svc: env.svc, Secret: secret}).HTTPServer(cfg.Listen)
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cfg.API != nil {
		if api, err := a.endpointAPI(env); err != nil {
			fmt.Fprintln(os.Stderr, "manager API disabled:", err)
		} else {
			go func() {
				t := time.NewTicker(time.Duration(cfg.API.PollSeconds) * time.Second)
				defer t.Stop()
				for {
					if _, err := env.svc.SyncAPI(ctx, api); err != nil {
						fmt.Fprintln(os.Stderr, "manager API:", err)
					}
					select {
					case <-ctx.Done():
						return
					case <-t.C:
					}
				}
			}()
		}
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	scheme := "http"
	if cfg.TLSCert != "" {
		scheme = "https"
	}
	fmt.Fprintf(a.out, "listening on %s://%s\n", scheme, cfg.Listen)
	var serr error
	if cfg.TLSCert != "" {
		serr = srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
	} else {
		serr = srv.ListenAndServe()
	}
	if !errors.Is(serr, http.ErrServerClosed) {
		return serr
	}
	return nil
}
