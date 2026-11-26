package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/jahin-7/netshield/internal/config"
	"github.com/jahin-7/netshield/internal/qos"
	"github.com/jahin-7/netshield/internal/qosbench"
)

func (a *app) loadQoS() (*qos.Config, *config.Config, error) {
	gw, err := a.loadConfig()
	if err != nil {
		return nil, nil, err
	}
	f, err := os.Open(a.qosPath)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var q qos.Config
	if err := dec.Decode(&q); err != nil {
		return nil, nil, fmt.Errorf("decode %s: %w", a.qosPath, err)
	}
	return &q, gw, q.Validate(gw, config.LabPolicy())
}

func (a *app) qos(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: qos plan|apply|rollback|status|stats|report")
	}
	if args[0] == "report" {
		return a.qosReport(args[1:])
	}
	q, gw, err := a.loadQoS()
	if err != nil {
		return err
	}
	m := &qos.Manager{Run: a.run, StateDir: a.stateDir, LAN: gw.LAN().Name}
	switch args[0] {
	case "plan":
		fmt.Fprint(a.out, qos.PlanText(qos.Plan(q, m.LAN)))
		return nil
	case "apply":
		return a.qosApply(ctx, m, q, args[1:])
	case "rollback":
		return m.Rollback(ctx)
	case "status":
		if err := m.Verify(ctx); err != nil {
			return err
		}
		fmt.Fprintf(a.out, "qos healthy (mode %s)\n", q.Mode)
		return nil
	case "stats":
		st, err := m.Stats(ctx)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(a.out)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}
	return errors.New("usage: qos plan|apply|rollback|status|stats|report")
}

func (a *app) qosApply(ctx context.Context, m *qos.Manager, q *qos.Config, args []string) error {
	fs := flag.NewFlagSet("qos apply", flag.ContinueOnError)
	after := fs.Duration("rollback-after", 60*time.Second, "roll back unless confirmed within this time")
	auto := fs.Bool("auto-confirm", false, "confirm automatically when the health check passes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(a.stateDir, "confirm"))
	if err := m.Apply(ctx, q); err != nil {
		return err
	}
	if err := m.Verify(ctx); err != nil {
		_ = m.Rollback(ctx)
		return fmt.Errorf("health check failed, rolled back: %w", err)
	}
	if *auto {
		fmt.Fprintf(a.out, "qos applied (mode %s)\n", q.Mode)
		return nil
	}
	return a.waitConfirm(*after, m.Rollback)
}

func (a *app) qosReport(args []string) error {
	fs := flag.NewFlagSet("qos report", flag.ContinueOnError)
	out := fs.String("out", "", "also write the markdown report to this file")
	if len(args) == 0 {
		return errors.New("usage: qos report DIR [--out FILE]")
	}
	dir := args[0]
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	runs, err := qosbench.LoadAll(dir)
	if err != nil {
		return err
	}
	sums := qosbench.Aggregate(runs)
	md := qosbench.Markdown(sums)
	fmt.Fprint(a.out, md)
	if *out != "" {
		if err := os.WriteFile(*out, []byte(md), 0o644); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(sums, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "summary.json"), data, 0o644)
}
