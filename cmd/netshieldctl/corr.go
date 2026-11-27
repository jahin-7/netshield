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
	"path/filepath"
	"time"

	"github.com/jahin-7/netshield/internal/corr"
	"github.com/jahin-7/netshield/internal/dnsfilter"
	"github.com/jahin-7/netshield/internal/ids"
)

const corrUsage = `usage: corr ingest [--follow] [--interval D]
       corr run
       corr findings [--device IP] [--level high|medium|low] [--min-score N] [--limit N] [--json]
       corr explain ALERT_ID
       corr status
       corr skew`

type corrEnv struct {
	cfg  *corr.Config
	db   *corr.DB
	ids  *ids.DB
	dns  *dnsfilter.DB
	in   *corr.Ingestor
	eng  *corr.Engine
	eve  string
	lan  netip.Prefix
	name map[string]string
}

func (a *app) corrOpen() (*corrEnv, error) {
	gw, err := a.loadConfig()
	if err != nil {
		return nil, err
	}
	cfg, err := corr.LoadConfig(a.corrPath)
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	lan, err := gw.LAN().Prefix()
	if err != nil {
		return nil, err
	}
	gwPrefix, err := netip.ParsePrefix(gw.LAN().Address)
	if err != nil {
		return nil, err
	}
	gwIP := gwPrefix.Addr()
	ic, err := ids.LoadConfig(a.idsPath)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, d := range ic.Devices {
		names[d.IP] = d.Name
	}
	dir := filepath.Join(a.stateDir, "corr")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	db, err := corr.OpenDB(filepath.Join(dir, "corr.db"))
	if err != nil {
		return nil, err
	}
	for _, d := range []string{"ids", "dns"} {
		if err := os.MkdirAll(filepath.Join(a.stateDir, d), 0o700); err != nil {
			return nil, err
		}
	}
	idb, err := ids.OpenDB(filepath.Join(a.stateDir, "ids", "ids.db"))
	if err != nil {
		return nil, err
	}
	ddb, err := dnsfilter.OpenDB(filepath.Join(a.stateDir, "dns", "dns.db"))
	if err != nil {
		return nil, err
	}
	eve := cfg.EVEPath
	if eve == "" {
		eve = (&ids.Manager{Dir: filepath.Join(a.stateDir, "ids")}).EveLog()
	}
	return &corrEnv{cfg: cfg, db: db, ids: idb, dns: ddb, eve: eve, lan: lan, name: names,
		in:  &corr.Ingestor{DB: db, Cfg: cfg, LAN: lan, Gateway: gwIP},
		eng: &corr.Engine{DB: db, Cfg: cfg, Alerts: idb, DNS: ddb, LAN: lan, Gateway: gwIP, Names: names}}, nil
}

func (e *corrEnv) close() {
	e.db.Close()
	e.ids.Close()
	e.dns.Close()
}

func (a *app) corr(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(corrUsage)
	}
	env, err := a.corrOpen()
	if err != nil {
		return err
	}
	defer env.close()
	now := time.Now()
	rest := args[1:]
	switch args[0] {
	case "ingest":
		fs := flag.NewFlagSet("corr ingest", flag.ContinueOnError)
		follow := fs.Bool("follow", false, "keep ingesting until interrupted")
		every := fs.Duration("interval", 2*time.Second, "interval between passes with --follow")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if !*follow {
			m, err := env.in.Ingest(ctx, env.eve, now)
			a.printJSON(m)
			return err
		}
		ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
		defer stop()
		t := time.NewTicker(*every)
		defer t.Stop()
		for {
			m, err := env.in.Ingest(ctx, env.eve, time.Now())
			if err != nil && ctx.Err() == nil {
				fmt.Fprintln(a.out, "ingest error:", err)
			}
			a.printJSON(m)
			select {
			case <-ctx.Done():
				return nil
			case <-t.C:
			}
		}
	case "run":
		fs, err := env.eng.Run(now)
		if err != nil {
			return err
		}
		a.printJSON(map[string]any{"findings": len(fs), "rules_version": corr.RulesVersion})
		return nil
	case "findings":
		return a.corrFindings(env, rest)
	case "explain":
		return a.corrExplain(env, rest)
	case "status":
		counts, err := env.db.Counts()
		if err != nil {
			return err
		}
		fl, err := env.db.ListFindings(corr.FindingFilter{Limit: 10000})
		if err != nil {
			return err
		}
		byLevel := map[string]int{}
		for _, f := range fl {
			byLevel[f.Level]++
		}
		a.printJSON(map[string]any{"records": counts, "findings_by_level": byLevel, "rules_version": corr.RulesVersion})
		return nil
	case "skew":
		return a.corrSkew(env)
	}
	return errors.New(corrUsage)
}

func (a *app) printJSON(v any) {
	enc := json.NewEncoder(a.out)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func (a *app) corrFindings(env *corrEnv, args []string) error {
	fs := flag.NewFlagSet("corr findings", flag.ContinueOnError)
	dev := fs.String("device", "", "device address")
	level := fs.String("level", "", "high, medium or low")
	min := fs.Int("min-score", 0, "minimum score")
	limit := fs.Int("limit", 50, "maximum findings")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	list, err := env.db.ListFindings(corr.FindingFilter{DeviceIP: *dev, Level: *level, MinScore: *min, Limit: *limit})
	if err != nil {
		return err
	}
	if list == nil {
		list = []corr.Finding{}
	}
	if *asJSON {
		a.printJSON(list)
		return nil
	}
	for _, f := range list {
		who := f.DeviceIP
		if f.DeviceName != "" {
			who = f.DeviceName
		}
		if who == "" {
			who = "(unattributed)"
		}
		fmt.Fprintf(a.out, "alert %-5d score %3d %-6s %-12s %-16s %s\n", f.AlertID, f.Score, f.Level, f.Confidence, who, f.Signature)
	}
	return nil
}

func (a *app) corrExplain(env *corrEnv, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: corr explain ALERT_ID")
	}
	var id int64
	if _, err := fmt.Sscan(args[0], &id); err != nil {
		return err
	}
	list, err := env.db.ListFindings(corr.FindingFilter{AlertID: id})
	if err != nil {
		return err
	}
	if len(list) == 0 {
		return fmt.Errorf("no finding for alert %d (run `corr run` first)", id)
	}
	f := list[0]
	fmt.Fprintf(a.out, "alert %d: %s (sid %d)\n", f.AlertID, f.Signature, f.SID)
	fmt.Fprintf(a.out, "device: %s %s  attribution: %s\n", f.DeviceIP, f.DeviceName, f.Attribution)
	fmt.Fprintf(a.out, "score %d (%s), confidence %s\n", f.Score, f.Level, f.Confidence)
	for _, r := range f.Reasons {
		fmt.Fprintf(a.out, "  %+4d  %-24s %s\n", r.Points, r.Rule, r.Detail)
	}
	for _, e := range f.Evidence {
		fmt.Fprintf(a.out, "  evidence [%s] %s\n", e.Source, e.Summary)
	}
	fmt.Fprintln(a.out, "This is an indicator, not proof of compromise.")
	return nil
}

func (a *app) corrSkew(env *corrEnv) error {
	recs, err := env.db.ListMeta(corr.MetaFilter{Kind: corr.KindConn, Limit: 10000})
	if err != nil {
		return err
	}
	var s, z []corr.Meta
	for _, r := range recs {
		switch r.Source {
		case corr.SourceEVE:
			s = append(s, r)
		case corr.SourceZeek:
			z = append(z, r)
		}
	}
	ms, ok := corr.EstimateSkew(s, z)
	if !ok {
		fmt.Fprintln(a.out, "insufficient evidence: fewer than 3 connections seen by both Suricata and Zeek")
		return nil
	}
	fmt.Fprintf(a.out, "zeek clock minus suricata clock: %d ms (set skew_ms for zeek to %d to correct it)\n", ms, -ms)
	return nil
}
