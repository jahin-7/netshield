package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/jahin-7/netshield/internal/config"
	"github.com/jahin-7/netshield/internal/dnsfilter"
	"github.com/jahin-7/netshield/internal/firewall"
)

const dnsUsage = `usage: dns plan|apply|rollback|stop|status
       dns feeds update [NAME] | status
       dns rule add --kind allow|deny --domain D [--device IP] [--expires DUR] [--reason TEXT] | list | remove ID
       dns ingest | queries [--device IP] [--blocked] [--limit N] | bypass | audit [--n N]
       dns fp report DOMAIN [--device IP] [--note TEXT] [--allow DUR] | list | resolve ID allowed|confirmed-block`

type dnsEnv struct {
	cfg *dnsfilter.Config
	gw  *config.Config
	mgr *dnsfilter.Manager
	db  *dnsfilter.DB
}

func (a *app) dnsOpen() (*dnsEnv, error) {
	gw, err := a.loadConfig()
	if err != nil {
		return nil, err
	}
	cfg, err := dnsfilter.LoadConfig(a.dnsPath)
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(gw); err != nil {
		return nil, err
	}
	lan, _ := gw.LAN().Prefix()
	dir := filepath.Join(a.stateDir, "dns")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	db, err := dnsfilter.OpenDB(filepath.Join(dir, "dns.db"))
	if err != nil {
		return nil, err
	}
	m := &dnsfilter.Manager{Run: a.run, Dir: dir, Binary: a.unbound, Checkconf: a.unboundCheck, LAN: lan}
	return &dnsEnv{cfg: cfg, gw: gw, mgr: m, db: db}, nil
}

func (a *app) dns(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(dnsUsage)
	}
	env, err := a.dnsOpen()
	if err != nil {
		return err
	}
	defer env.db.Close()
	now := time.Now()
	rest := args[1:]
	switch args[0] {
	case "plan":
		c, err := env.mgr.Plan(env.cfg, env.db, now)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.out, "globally blocked domains: %d\nglobal allow exceptions: %d\n", c.Summary.GlobalBlocked, c.Summary.GlobalAllowed)
		for ip, n := range c.Summary.Views {
			fmt.Fprintf(a.out, "device %s: %d policy differences\n", ip, n)
		}
		fmt.Fprint(a.out, "\n"+c.Conf)
		return nil
	case "apply":
		return a.dnsApply(ctx, env, rest, now)
	case "rollback":
		return env.mgr.Rollback(ctx, env.cfg)
	case "stop":
		return env.mgr.Stop()
	case "status":
		return a.dnsStatus(ctx, env, now)
	case "feeds":
		return a.dnsFeeds(ctx, env, rest, now)
	case "rule":
		return a.dnsRule(env, rest, now)
	case "ingest":
		e, _, err := env.mgr.BuildEngine(env.cfg, env.db, now)
		if err != nil {
			return err
		}
		n, err := dnsfilter.Ingest(env.db, env.cfg, e, env.mgr.QueryLog(), now)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.out, "stored %d queries\n", n)
		return nil
	case "queries":
		return a.dnsQueries(env, rest)
	case "bypass":
		return a.dnsBypass(ctx, env, now)
	case "audit":
		fs := flag.NewFlagSet("dns audit", flag.ContinueOnError)
		n := fs.Int("n", 20, "entries")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		log, err := env.db.AuditLog(*n)
		if err != nil {
			return err
		}
		for _, e := range log {
			fmt.Fprintf(a.out, "%s  %-22s %s\n", time.Unix(e.TS, 0).UTC().Format(time.RFC3339), e.Action, e.Detail)
		}
		return nil
	case "fp":
		return a.dnsFP(env, rest, now)
	}
	return errors.New(dnsUsage)
}

func (a *app) dnsApply(ctx context.Context, env *dnsEnv, args []string, now time.Time) error {
	fs := flag.NewFlagSet("dns apply", flag.ContinueOnError)
	after := fs.Duration("rollback-after", 60*time.Second, "roll back unless confirmed within this time")
	auto := fs.Bool("auto-confirm", false, "confirm automatically when the health check passes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(a.stateDir, "confirm"))
	hadPrevious := false
	if st, err := env.mgr.Status(ctx, env.cfg, now); err == nil && st.Version > 0 {
		hadPrevious = true
	}
	if err := env.mgr.Apply(ctx, env.cfg, env.db, now); err != nil {
		return err
	}
	if *auto {
		fmt.Fprintln(a.out, "dns applied and healthy")
		return nil
	}
	rollback := env.mgr.Rollback
	if !hadPrevious {
		rollback = func(ctx context.Context, _ *dnsfilter.Config) error { return env.mgr.Stop() }
	}
	return a.waitConfirm(*after, func(ctx context.Context) error { return rollback(ctx, env.cfg) })
}

func (a *app) dnsStatus(ctx context.Context, env *dnsEnv, now time.Time) error {
	s, err := env.mgr.Status(ctx, env.cfg, now)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, "resolver running: %v, healthy: %v, config version: %d\n", s.Running, s.Healthy, s.Version)
	if s.Error != "" {
		fmt.Fprintf(a.out, "resolver error: %s\n", s.Error)
	}
	for _, f := range s.Feeds {
		fmt.Fprintf(a.out, "feed %-12s %-8s %-9s %7d entries  %s\n", f.Name, f.Category, f.State, f.Count, f.Detail)
	}
	if s.Stale > 0 {
		fmt.Fprintf(a.out, "WARNING: %d feed(s) are not fresh; blocking uses the last good data\n", s.Stale)
	}
	if !s.Running || !s.Healthy {
		return errors.New("resolver is not healthy")
	}
	return nil
}

func (a *app) dnsFeeds(ctx context.Context, env *dnsEnv, args []string, now time.Time) error {
	if len(args) == 0 {
		return errors.New("usage: dns feeds update [NAME] | status")
	}
	store := env.mgr.FeedStore()
	switch args[0] {
	case "update":
		failed := 0
		for _, f := range env.cfg.Feeds {
			if len(args) > 1 && args[1] != f.Name {
				continue
			}
			if err := store.Update(ctx, f, dnsfilter.DefaultFetcher, now); err != nil {
				fmt.Fprintf(a.out, "feed %s: FAILED (previous data kept): %v\n", f.Name, err)
				_ = env.db.Audit(now, "feed-update-failed", map[string]any{"feed": f.Name, "error": err.Error()})
				failed++
				continue
			}
			fmt.Fprintf(a.out, "feed %s: updated\n", f.Name)
			_ = env.db.Audit(now, "feed-update", map[string]any{"feed": f.Name})
		}
		if failed > 0 {
			return fmt.Errorf("%d feed(s) failed to update", failed)
		}
		return nil
	case "status":
		ss, err := store.Status(env.cfg, now)
		if err != nil {
			return err
		}
		meta, _ := store.LoadMeta()
		for _, s := range ss {
			m := meta[s.Name]
			fmt.Fprintf(a.out, "%-12s %-8s %-9s %7d entries  source %s  sha256 %.12s  %s\n", s.Name, s.Category, s.State, s.Count, m.Source, m.SHA256, s.Detail)
		}
		return nil
	}
	return errors.New("usage: dns feeds update [NAME] | status")
}

func (a *app) deviceIP(env *dnsEnv, s string) (string, error) {
	if s == "" {
		return "", nil
	}
	ip, err := netip.ParseAddr(s)
	lan, _ := env.gw.LAN().Prefix()
	if err != nil || !ip.Is4() || !lan.Contains(ip) {
		return "", fmt.Errorf("device %q must be an IPv4 address inside %s", s, lan.Masked())
	}
	return s, nil
}

func (a *app) dnsRule(env *dnsEnv, args []string, now time.Time) error {
	if len(args) == 0 {
		return errors.New("usage: dns rule add|list|remove")
	}
	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("dns rule add", flag.ContinueOnError)
		kind := fs.String("kind", "", "allow or deny")
		domain := fs.String("domain", "", "domain (covers its subdomains)")
		device := fs.String("device", "", "limit the rule to one device IP")
		expires := fs.Duration("expires", 0, "expire after this long (0 = never)")
		reason := fs.String("reason", "", "why")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		dev, err := a.deviceIP(env, *device)
		if err != nil {
			return err
		}
		var exp time.Time
		if *expires > 0 {
			exp = now.Add(*expires)
		}
		id, err := env.db.AddRule(now, *kind, *domain, dev, *reason, exp)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.out, "rule %d added; run `dns apply` to enforce it\n", id)
		return nil
	case "list":
		rules, err := env.db.ActiveRules(now)
		if err != nil {
			return err
		}
		if rules == nil {
			rules = []dnsfilter.Rule{}
		}
		enc := json.NewEncoder(a.out)
		enc.SetIndent("", "  ")
		return enc.Encode(rules)
	case "remove":
		if len(args) != 2 {
			return errors.New("usage: dns rule remove ID")
		}
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return err
		}
		return env.db.RemoveRule(now, id)
	}
	return errors.New("usage: dns rule add|list|remove")
}

func (a *app) dnsQueries(env *dnsEnv, args []string) error {
	fs := flag.NewFlagSet("dns queries", flag.ContinueOnError)
	device := fs.String("device", "", "client IP")
	blocked := fs.Bool("blocked", false, "only blocked queries")
	limit := fs.Int("limit", 50, "maximum rows")
	if err := fs.Parse(args); err != nil {
		return err
	}
	decision := ""
	if *blocked {
		decision = dnsfilter.DecisionBlocked
	}
	qs, err := env.db.ListQueries(*device, decision, *limit)
	if err != nil {
		return err
	}
	if qs == nil {
		qs = []dnsfilter.QueryRecord{}
	}
	enc := json.NewEncoder(a.out)
	enc.SetIndent("", "  ")
	return enc.Encode(qs)
}

func (a *app) dnsBypass(ctx context.Context, env *dnsEnv, now time.Time) error {
	fw := &firewall.Manager{Run: a.run, StateDir: a.stateDir}
	clients, err := fw.Bypass(ctx)
	if err != nil {
		return err
	}
	for _, c := range clients {
		prev, _ := env.db.GetKV("bypass:" + c.IP)
		last, _ := strconv.ParseInt(prev, 10, 64)
		note := ""
		if c.Packets > last {
			note = "  (new activity)"
			_ = env.db.Audit(now, "resolver-bypass", map[string]any{"client": c.IP, "packets": c.Packets})
			_ = env.db.SetKV("bypass:"+c.IP, strconv.FormatInt(c.Packets, 10))
		}
		fmt.Fprintf(a.out, "%s  %d packets to other DNS resolvers (port 53/853)%s\n", c.IP, c.Packets, note)
	}
	if len(clients) == 0 {
		fmt.Fprintln(a.out, "no clients are using other DNS resolvers")
	}
	return nil
}

func (a *app) dnsFP(env *dnsEnv, args []string, now time.Time) error {
	if len(args) == 0 {
		return errors.New("usage: dns fp report|list|resolve")
	}
	switch args[0] {
	case "report":
		if len(args) < 2 {
			return errors.New("usage: dns fp report DOMAIN [--device IP] [--note TEXT] [--allow DUR]")
		}
		fs := flag.NewFlagSet("dns fp report", flag.ContinueOnError)
		device := fs.String("device", "", "device that was affected")
		note := fs.String("note", "", "what broke")
		allow := fs.Duration("allow", 0, "also allow the domain temporarily for this long")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		dev, err := a.deviceIP(env, *device)
		if err != nil {
			return err
		}
		id, err := env.db.ReportFalsePositive(now, args[1], dev, *note)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.out, "report %d recorded\n", id)
		if *allow > 0 {
			rid, err := env.db.AddRule(now, "allow", args[1], dev, fmt.Sprintf("temporary allow for false-positive report %d", id), now.Add(*allow))
			if err != nil {
				return err
			}
			fmt.Fprintf(a.out, "temporary allow rule %d added for %s; run `dns apply` to enforce it\n", rid, *allow)
		}
		return nil
	case "list":
		fps, err := env.db.ListFalsePositives()
		if err != nil {
			return err
		}
		if fps == nil {
			fps = []dnsfilter.FalsePositive{}
		}
		enc := json.NewEncoder(a.out)
		enc.SetIndent("", "  ")
		return enc.Encode(fps)
	case "resolve":
		if len(args) != 3 {
			return errors.New("usage: dns fp resolve ID allowed|confirmed-block")
		}
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return err
		}
		return env.db.ResolveFalsePositive(now, id, args[2])
	}
	return errors.New("usage: dns fp report|list|resolve")
}
