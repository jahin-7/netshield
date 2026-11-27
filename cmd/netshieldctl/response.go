package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jahin-7/netshield/internal/config"
	"github.com/jahin-7/netshield/internal/dnsfilter"
	"github.com/jahin-7/netshield/internal/ids"
	"github.com/jahin-7/netshield/internal/response"
)

const responseUsage = `usage: response status
       response block-ip NET | quarantine IP|MAC | block-domain DOMAIN   [--reason TEXT] [--ttl D] [--alert N] [--actor NAME]
                                  (approve and enforce immediately, as the named administrator)
       response propose block-ip|quarantine|block-domain TARGET ...   (same flags; nothing is enforced)
       response list [--all] [--limit N] | approve ID | reject ID [--why TEXT] | lift ID [--why TEXT]
       response reconcile [--follow] [--interval D]
       response release-all         (emergency: remove all enforcement)
       response audit [--n N] [--action ID]`

type respEnv struct {
	mgr  *response.Manager
	gw   *config.Config
	db   *response.DB
	done []func()
}

func (e *respEnv) close() {
	for _, f := range e.done {
		f()
	}
	e.db.Close()
}

// sshClient returns the address of the SSH session running this command, which
// is protected from every action so an administrator cannot lock themselves out.
func sshClient() netip.Addr {
	f := strings.Fields(os.Getenv("SSH_CONNECTION"))
	if len(f) > 0 {
		if a, err := netip.ParseAddr(f[0]); err == nil && a.Is4() {
			return a
		}
	}
	return netip.Addr{}
}

type dnsDomains struct{ db *dnsfilter.DB }

func (d dnsDomains) Deny(now time.Time, domain, reason string, expires time.Time) (int64, error) {
	return d.db.AddRule(now, "deny", domain, "", reason, expires)
}

func (d dnsDomains) Remove(now time.Time, id int64) error {
	err := d.db.RemoveRule(now, id)
	if err != nil && strings.Contains(err.Error(), "no such active rule") {
		return nil // already expired or removed
	}
	return err
}

func (a *app) respOpen() (*respEnv, error) {
	gw, err := a.loadConfig()
	if err != nil {
		return nil, err
	}
	cfg, err := response.LoadConfig(a.respPath)
	if err != nil {
		return nil, err
	}
	guard, err := response.NewGuard(gw, cfg, sshClient())
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(a.stateDir, "response")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	db, err := response.OpenDB(filepath.Join(dir, "response.db"))
	if err != nil {
		return nil, err
	}
	if u, err := user.Current(); err == nil {
		db.OSUser = fmt.Sprintf("%s(%s)", u.Username, u.Uid)
	}
	env := &respEnv{gw: gw, db: db}
	m := &response.Manager{DB: db, Run: a.run, Cfg: cfg, Guard: guard}
	if p := filepath.Join(a.stateDir, "ids", "ids.db"); fileExists(p) {
		if idb, err := ids.OpenDB(p); err == nil {
			env.done = append(env.done, func() { idb.Close() })
			m.Alerts = idb.HasEvent
		}
	}
	if p := filepath.Join(a.stateDir, "dns", "dns.db"); fileExists(p) {
		if ddb, err := dnsfilter.OpenDB(p); err == nil {
			env.done = append(env.done, func() { ddb.Close() })
			m.Domains = dnsDomains{ddb}
		}
	}
	env.mgr = m
	return env, nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func defaultActor() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "admin"
}

func (a *app) response(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(responseUsage)
	}
	if args[0] == "release-all" {
		return a.respReleaseAll(ctx, args[1:])
	}
	env, err := a.respOpen()
	if err != nil {
		return err
	}
	defer env.close()
	m, rest := env.mgr, args[1:]
	switch args[0] {
	case "status":
		return a.respStatus(ctx, env)
	case "block-ip", "quarantine", "block-domain":
		return a.respCreate(ctx, env, args[0], rest, true)
	case "propose":
		if len(rest) == 0 {
			return errors.New(responseUsage)
		}
		return a.respCreate(ctx, env, rest[0], rest[1:], false)
	case "list":
		fs := flag.NewFlagSet("response list", flag.ContinueOnError)
		all := fs.Bool("all", false, "include finished actions")
		limit := fs.Int("limit", 50, "most recent N")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		var list []response.Action
		if *all {
			list, err = m.DB.List(*limit)
		} else {
			list, err = m.DB.List(*limit, response.StatusActive, response.StatusPending)
		}
		if err != nil {
			return err
		}
		if list == nil {
			list = []response.Action{}
		}
		enc := json.NewEncoder(a.out)
		enc.SetIndent("", "  ")
		return enc.Encode(list)
	case "approve", "reject", "lift":
		return a.respDecide(ctx, env, args[0], rest)
	case "reconcile":
		return a.respReconcile(ctx, env, rest)
	case "audit":
		fs := flag.NewFlagSet("response audit", flag.ContinueOnError)
		n := fs.Int("n", 20, "entries")
		act := fs.Int64("action", 0, "only this action id")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		log, err := m.DB.AuditLog(*n, *act)
		if err != nil {
			return err
		}
		for _, e := range log {
			fmt.Fprintf(a.out, "%d  %s  %-10s %-22s #%d os=%s %s\n", e.ID, e.Time.Format(time.RFC3339), e.Actor, e.Event, e.ActionID, e.OSUser, e.Detail)
		}
		return nil
	}
	return errors.New(responseUsage)
}

func (a *app) respCreate(ctx context.Context, env *respEnv, cmd string, args []string, enforce bool) error {
	kinds := map[string]string{"block-ip": response.KindIP, "quarantine": response.KindQuarantine, "block-domain": response.KindDomain}
	kind, ok := kinds[cmd]
	if !ok || len(args) == 0 {
		return errors.New(responseUsage)
	}
	target := args[0]
	fs := flag.NewFlagSet("response "+cmd, flag.ContinueOnError)
	reason := fs.String("reason", "", "why (required)")
	ttl := fs.Duration("ttl", 0, "how long it lasts (default from the configuration)")
	alert := fs.Int64("alert", 0, "id of the IDS alert that prompted this")
	actor := fs.String("actor", defaultActor(), "who is asking")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	act, err := env.mgr.Propose(ctx, response.Request{Kind: kind, Target: target, Reason: *reason, SourceAlert: *alert, TTL: *ttl, Actor: *actor})
	if err != nil {
		return err
	}
	for _, w := range act.Warnings {
		fmt.Fprintln(a.out, "warning:", w)
	}
	if !enforce {
		fmt.Fprintf(a.out, "proposed %s; nothing is enforced until `response approve %d`\n", act, act.ID)
		return nil
	}
	act, err = env.mgr.Approve(ctx, act.ID, *actor)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, "%s enforced until %s; undo with `response lift %d`\n", act, act.ExpiresAt.Format(time.RFC3339), act.ID)
	if kind == response.KindDomain {
		fmt.Fprintln(a.out, "run `dns apply` for the DNS filter to enforce the new rule")
	}
	return nil
}

func (a *app) respDecide(ctx context.Context, env *respEnv, cmd string, args []string) error {
	if len(args) == 0 {
		return errors.New(responseUsage)
	}
	id, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil {
		return fmt.Errorf("%q is not an action id", args[0])
	}
	fs := flag.NewFlagSet("response "+cmd, flag.ContinueOnError)
	why := fs.String("why", "", "note for the audit trail")
	actor := fs.String("actor", defaultActor(), "who is deciding")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch cmd {
	case "approve":
		act, err := env.mgr.Approve(ctx, id, *actor)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.out, "%s enforced until %s\n", act, act.ExpiresAt.Format(time.RFC3339))
		if act.Kind == response.KindDomain {
			fmt.Fprintln(a.out, "run `dns apply` for the DNS filter to enforce the new rule")
		}
	case "reject":
		if err := env.mgr.Reject(id, *actor, *why); err != nil {
			return err
		}
		fmt.Fprintf(a.out, "action %d rejected\n", id)
	case "lift":
		if err := env.mgr.Lift(ctx, id, *actor, *why); err != nil {
			return err
		}
		fmt.Fprintf(a.out, "action %d lifted\n", id)
	}
	return nil
}

func (a *app) respReconcile(ctx context.Context, env *respEnv, args []string) error {
	fs := flag.NewFlagSet("response reconcile", flag.ContinueOnError)
	follow := fs.Bool("follow", false, "keep reconciling")
	interval := fs.Duration("interval", 10*time.Second, "pause between passes with --follow")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pass := func() error {
		res, err := env.mgr.Reconcile(ctx)
		if res != nil {
			fmt.Fprintf(a.out, "active=%d expired=%d ended=%v ip_updated=%d\n", res.Active, res.Expired, res.Ended, res.Updated)
		}
		return err
	}
	if !*follow {
		return pass()
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()
	for {
		if err := pass(); err != nil {
			fmt.Fprintln(os.Stderr, "reconcile:", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(*interval):
		}
	}
}

// respReleaseAll removes the firewall table before it looks at any database,
// so it still works when the state is damaged.
func (a *app) respReleaseAll(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("response release-all", flag.ContinueOnError)
	actor := fs.String("actor", defaultActor(), "who is doing this")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := response.ReleaseAll(ctx, a.run); err != nil {
		return err
	}
	fmt.Fprintln(a.out, "all NetShield response enforcement removed from the firewall")
	env, err := a.respOpen()
	if err != nil {
		return fmt.Errorf("enforcement is gone, but the action database could not be updated: %w", err)
	}
	defer env.close()
	n, err := env.mgr.ReleaseAll(ctx, *actor)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, "%d active actions marked lifted\n", n)
	return nil
}

func (a *app) respStatus(ctx context.Context, env *respEnv) error {
	m := env.mgr
	act, err := m.DB.Active()
	if err != nil {
		return err
	}
	pend, _ := m.DB.List(1000, response.StatusPending)
	enforced := 0
	for _, x := range act {
		if x.Kind != response.KindDomain {
			enforced++
		}
	}
	mode := "observe-only"
	if len(act) > 0 {
		mode = "enforcing administrator-approved actions"
	}
	fmt.Fprintf(a.out, "mode: %s (automatic blocking does not exist)\n", mode)
	fmt.Fprintf(a.out, "active: %d, pending approval: %d\n", len(act), len(pend))
	_, terr := a.run.Run(ctx, "", "nft", "list", "table", "ip", response.Table)
	loaded := terr == nil
	fmt.Fprintf(a.out, "firewall table %s: %v\n", response.Table, map[bool]string{true: "loaded", false: "absent"}[loaded])
	if enforced > 0 && !loaded {
		fmt.Fprintln(a.out, "WARNING: actions are active but the table is missing; run `response reconcile`")
	}
	if enforced == 0 && loaded {
		fmt.Fprintln(a.out, "WARNING: the table is loaded but no action is active; run `response reconcile` or `response release-all`")
	}
	var prot []string
	for _, p := range env.mgr.Guard.Protected() {
		prot = append(prot, p.String())
	}
	fmt.Fprintf(a.out, "protected (never blocked): %s\n", strings.Join(prot, ", "))
	return nil
}
