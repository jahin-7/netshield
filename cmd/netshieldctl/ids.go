package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"time"

	"github.com/jahin-7/netshield/internal/config"
	"github.com/jahin-7/netshield/internal/ids"
)

const idsUsage = `usage: ids plan|apply [--rollback-after D] [--auto-confirm]|rollback|stop|status
       ids rules update [NAME] | status
       ids ingest [--follow] [--interval D]
       ids events [--device IP] [--level high|medium|low] [--sid N] [--suppressed] [--limit N]
       ids suppress add --sid N [--src CIDR] [--dst CIDR] [--expires D] [--reason TEXT] | list | remove ID
       ids audit [--n N]`

type idsEnv struct {
	cfg *ids.Config
	gw  *config.Config
	mgr *ids.Manager
	db  *ids.DB
	in  *ids.Ingestor
}

func (a *app) idsOpen() (*idsEnv, error) {
	gw, err := a.loadConfig()
	if err != nil {
		return nil, err
	}
	cfg, err := ids.LoadConfig(a.idsPath)
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(gw); err != nil {
		return nil, err
	}
	lan, _ := gw.LAN().Prefix()
	dir := filepath.Join(a.stateDir, "ids")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	db, err := ids.OpenDB(filepath.Join(dir, "ids.db"))
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, d := range cfg.Devices {
		names[d.IP] = d.Name
	}
	return &idsEnv{cfg: cfg, gw: gw, db: db,
		mgr: &ids.Manager{Run: a.run, Dir: dir, Binary: a.suricata, LAN: lan},
		in:  &ids.Ingestor{DB: db, Cfg: cfg, LAN: lan, Names: names}}, nil
}

func (a *app) ids(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(idsUsage)
	}
	env, err := a.idsOpen()
	if err != nil {
		return err
	}
	defer env.db.Close()
	now := time.Now()
	rest := args[1:]
	switch args[0] {
	case "plan":
		out, err := env.mgr.Plan(env.cfg)
		if err != nil {
			return err
		}
		fmt.Fprint(a.out, out)
		return nil
	case "apply":
		return a.idsApply(ctx, env, rest, now)
	case "rollback":
		return env.mgr.Rollback(ctx, env.cfg)
	case "stop":
		return env.mgr.Stop()
	case "status":
		return a.idsStatus(ctx, env, now)
	case "rules":
		return a.idsRules(ctx, env, rest, now)
	case "ingest":
		return a.idsIngest(ctx, env, rest, now)
	case "events":
		return a.idsEvents(env, rest)
	case "suppress":
		return a.idsSuppress(env, rest, now)
	case "audit":
		fs := flag.NewFlagSet("ids audit", flag.ContinueOnError)
		n := fs.Int("n", 20, "entries")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		log, err := env.db.AuditLog(*n)
		if err != nil {
			return err
		}
		for _, e := range log {
			fmt.Fprintf(a.out, "%s  %-18s %s\n", time.Unix(e.TS, 0).UTC().Format(time.RFC3339), e.Action, e.Detail)
		}
		return nil
	}
	return errors.New(idsUsage)
}

func (a *app) idsApply(ctx context.Context, env *idsEnv, args []string, now time.Time) error {
	fs := flag.NewFlagSet("ids apply", flag.ContinueOnError)
	after := fs.Duration("rollback-after", 60*time.Second, "roll back unless confirmed within this time")
	auto := fs.Bool("auto-confirm", false, "confirm automatically when the health check passes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(a.stateDir, "confirm"))
	hadPrevious := false
	if st, err := env.mgr.Status(ctx, env.cfg, env.db, now); err == nil && st.Version > 0 {
		hadPrevious = true
	}
	if err := env.mgr.Apply(ctx, env.cfg, env.db, now); err != nil {
		return err
	}
	if *auto {
		fmt.Fprintln(a.out, "sensor applied and healthy (passive; nothing is blocked)")
		return nil
	}
	return a.waitConfirm(*after, func(ctx context.Context) error {
		if hadPrevious {
			return env.mgr.Rollback(ctx, env.cfg)
		}
		return env.mgr.Stop()
	})
}

func (a *app) idsStatus(ctx context.Context, env *idsEnv, now time.Time) error {
	s, err := env.mgr.Status(ctx, env.cfg, env.db, now)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, "sensor running: %v, healthy: %v, config version: %d, engine: %s\n", s.Running, s.Healthy, s.Version, s.Engine)
	if s.Stats != nil {
		fmt.Fprintf(a.out, "capture: %d packets, %d kernel drops (%.2f%%), %d rules loaded, %d failed\n",
			s.Stats.KernelPackets, s.Stats.KernelDrops, s.DropPct, s.Stats.RulesLoaded, s.Stats.RulesFailed)
	}
	fmt.Fprintf(a.out, "ingest lag: %d bytes\n", s.LagBytes)
	stale := 0
	for _, r := range s.Rules {
		fmt.Fprintf(a.out, "rules %-12s %-8s %7d rules  %s\n", r.Name, r.State, r.Count, r.Detail)
		if r.State != "fresh" {
			stale++
		}
	}
	if stale > 0 {
		fmt.Fprintf(a.out, "WARNING: %d rule source(s) are not fresh; the sensor uses the last validated rules\n", stale)
	}
	if s.Error != "" {
		fmt.Fprintf(a.out, "sensor error: %s\n", s.Error)
	}
	if !s.Running || !s.Healthy {
		return errors.New("sensor is not healthy")
	}
	return nil
}

func (a *app) idsRules(ctx context.Context, env *idsEnv, args []string, now time.Time) error {
	if len(args) == 0 {
		return errors.New("usage: ids rules update [NAME] | status")
	}
	store := env.mgr.Rules()
	switch args[0] {
	case "update":
		failed := 0
		for _, s := range env.cfg.RuleSources {
			if len(args) > 1 && args[1] != s.Name {
				continue
			}
			if err := store.Update(ctx, s, ids.DefaultFetcher, env.mgr.TestRuleFile(env.cfg), now); err != nil {
				fmt.Fprintf(a.out, "rules %s: FAILED (previous rules kept): %v\n", s.Name, err)
				_ = env.db.Audit(now, "rules-update-failed", map[string]any{"source": s.Name, "error": err.Error()})
				failed++
				continue
			}
			fmt.Fprintf(a.out, "rules %s: updated\n", s.Name)
			_ = env.db.Audit(now, "rules-update", map[string]any{"source": s.Name})
		}
		if failed > 0 {
			return fmt.Errorf("%d rule source(s) failed to update", failed)
		}
		return nil
	case "status":
		rs, err := store.Status(env.cfg, now)
		if err != nil {
			return err
		}
		meta, _ := store.LoadMeta()
		for _, r := range rs {
			m := meta[r.Name]
			fmt.Fprintf(a.out, "%-12s %-8s %7d rules  source %s  sha256 %.12s  %s\n", r.Name, r.State, r.Count, m.Source, m.SHA256, r.Detail)
		}
		return nil
	}
	return errors.New("usage: ids rules update [NAME] | status")
}

func (a *app) idsIngest(ctx context.Context, env *idsEnv, args []string, now time.Time) error {
	fs := flag.NewFlagSet("ids ingest", flag.ContinueOnError)
	follow := fs.Bool("follow", false, "keep ingesting until interrupted")
	every := fs.Duration("interval", 2*time.Second, "poll interval with --follow")
	if err := fs.Parse(args); err != nil {
		return err
	}
	show := func(m ids.Metrics, err error) {
		if err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintln(a.out, "ingest error:", err)
		}
		if m.Lines > 0 {
			fmt.Fprintf(a.out, "lines %d: %d alerts (%d stored, %d deduplicated, %d suppressed), %d stats, %d ignored, %d malformed, %d oversize; max queue %d\n",
				m.Lines, m.Alerts, m.Stored, m.Deduped, m.Suppressed, m.StatsEvents, m.Ignored, m.Malformed, m.Oversize, m.MaxQueue)
		}
	}
	if *follow {
		ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
		defer stop()
		env.in.Follow(ctx, env.mgr.EveLog(), *every, show)
		return nil
	}
	m, err := env.in.Ingest(ctx, env.mgr.EveLog(), now)
	show(m, err)
	if err == nil && m.Lines == 0 {
		fmt.Fprintln(a.out, "no new events")
	}
	return err
}

func (a *app) idsEvents(env *idsEnv, args []string) error {
	fs := flag.NewFlagSet("ids events", flag.ContinueOnError)
	device := fs.String("device", "", "LAN device address")
	level := fs.String("level", "", "high, medium or low")
	sid := fs.Int64("sid", 0, "signature id")
	sup := fs.Bool("suppressed", false, "include suppressed events")
	limit := fs.Int("limit", 100, "maximum rows")
	if err := fs.Parse(args); err != nil {
		return err
	}
	evs, err := env.db.ListEvents(ids.EventFilter{DeviceIP: *device, Level: *level, SID: *sid, IncludeSuppressed: *sup, Limit: *limit})
	if err != nil {
		return err
	}
	if evs == nil {
		evs = []ids.StoredEvent{}
	}
	enc := json.NewEncoder(a.out)
	enc.SetIndent("", "  ")
	return enc.Encode(evs)
}

func (a *app) idsSuppress(env *idsEnv, args []string, now time.Time) error {
	if len(args) == 0 {
		return errors.New("usage: ids suppress add|list|remove")
	}
	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("ids suppress add", flag.ContinueOnError)
		sid := fs.Int64("sid", 0, "signature id")
		src := fs.String("src", "", "limit to this source address or CIDR")
		dst := fs.String("dst", "", "limit to this destination address or CIDR")
		expires := fs.Duration("expires", 0, "expire after this long (0 = never)")
		reason := fs.String("reason", "", "why")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var exp time.Time
		if *expires > 0 {
			exp = now.Add(*expires)
		}
		id, err := env.db.AddSuppression(now, *sid, *src, *dst, *reason, exp)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.out, "suppression %d added; it applies to events ingested from now on\n", id)
		return nil
	case "list":
		rules, err := env.db.ActiveSuppressions(now)
		if err != nil {
			return err
		}
		if rules == nil {
			rules = []ids.Suppression{}
		}
		enc := json.NewEncoder(a.out)
		enc.SetIndent("", "  ")
		return enc.Encode(rules)
	case "remove":
		if len(args) != 2 {
			return errors.New("usage: ids suppress remove ID")
		}
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return err
		}
		return env.db.RemoveSuppression(now, id)
	}
	return errors.New("usage: ids suppress add|list|remove")
}
