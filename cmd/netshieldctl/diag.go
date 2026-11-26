package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jahin-7/netshield/internal/diag"
)

func (a *app) diag(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: diag run|history|report|bufferbloat")
	}
	switch args[0] {
	case "run":
		return a.diagRun(ctx, args[1:])
	case "history":
		return a.diagHistory(args[1:])
	case "report":
		return a.diagReport(args[1:])
	case "bufferbloat":
		return a.diagBloat(ctx, args[1:])
	}
	return errors.New("usage: diag run|history|report|bufferbloat")
}

func (a *app) diagRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("diag run", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the snapshot as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := diag.LoadConfig(a.diagPath)
	if err != nil {
		return err
	}
	pr := &diag.Prober{Run: a.run}
	s := pr.Collect(ctx, c)
	s.Bloat = diag.LatestBloat(a.stateDir, 24*time.Hour)
	recent, err := diag.Recent(a.stateDir, 5)
	if err != nil {
		return err
	}
	s.Diagnoses = diag.Diagnose(s, c.Th(), diag.Persisted(recent))
	if _, err := diag.Save(a.stateDir, s); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(a.out)
		enc.SetIndent("", "  ")
		return enc.Encode(s)
	}
	for _, d := range s.Diagnoses {
		fmt.Fprintf(a.out, "[%s] %s (%s)\n", d.Confidence, d.Title, d.ID)
		for _, e := range d.Evidence {
			fmt.Fprintf(a.out, "    - %s\n", e)
		}
		fmt.Fprintf(a.out, "    next: %s\n", d.NextTest)
	}
	return nil
}

func (a *app) diagHistory(args []string) error {
	fs := flag.NewFlagSet("diag history", flag.ContinueOnError)
	n := fs.Int("n", 10, "number of snapshots")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := diag.LoadConfig(a.diagPath)
	if err != nil {
		return err
	}
	recent, err := diag.Recent(a.stateDir, *n)
	if err != nil {
		return err
	}
	for _, s := range recent {
		var ids []string
		for _, d := range s.Diagnoses {
			ids = append(ids, d.ID+" ("+string(d.Confidence)+")")
		}
		fmt.Fprintf(a.out, "%s  %s\n", s.Time.In(c.Location()).Format("2006-01-02 15:04:05"), strings.Join(ids, ", "))
	}
	return nil
}

func (a *app) diagReport(args []string) error {
	fs := flag.NewFlagSet("diag report", flag.ContinueOnError)
	out := fs.String("out", "", "write the report to this file instead of stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := diag.LoadConfig(a.diagPath)
	if err != nil {
		return err
	}
	recent, err := diag.Recent(a.stateDir, 1)
	if err != nil {
		return err
	}
	if len(recent) == 0 {
		return errors.New("no snapshots yet; run `diag run` first")
	}
	md := diag.Report(recent[0], c.Location())
	if *out == "" {
		fmt.Fprint(a.out, md)
		return nil
	}
	return os.WriteFile(*out, []byte(md), 0o600)
}

func (a *app) diagBloat(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("diag bufferbloat", flag.ContinueOnError)
	server := fs.String("server", "", "iperf3 server that generates the load (required)")
	target := fs.String("target", "", "ping target during the test (default: the server)")
	dur := fs.Duration("duration", 8*time.Second, "length of each direction (4s-60s)")
	sched := fs.String("scheduler", "", "label recorded with the result, for example fifo or cake")
	minInterval := fs.Duration("min-interval", 30*time.Minute, "refuse to run again sooner than this")
	yes := fs.Bool("yes", false, "acknowledge that the test saturates the connection")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *server == "" {
		return errors.New("--server is required")
	}
	b, err := diag.RunBufferbloat(ctx, a.run, diag.BloatConfig{Server: *server, Target: *target, Duration: *dur,
		Scheduler: *sched, MinInterval: *minInterval, StateDir: a.stateDir, Acknowledge: *yes})
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, "idle latency %.1f ms, loaded %.1f ms (p95 %.1f); up %.1f Mbit/s, down %.1f Mbit/s\n",
		b.UnloadedAvgMS, b.LoadedAvgMS, b.LoadedP95MS, b.UpMbit, b.DownMbit)
	return nil
}
