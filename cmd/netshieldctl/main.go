// Command netshieldctl manages the NetShield gateway: configuration checks,
// firewall apply/rollback, DHCP, device inventory and backups.
//
// Phase 2 only supports --mode lab, which restricts every operation to the
// namespace lab's interfaces.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/jahin-7/netshield/internal/backup"
	"github.com/jahin-7/netshield/internal/config"
	"github.com/jahin-7/netshield/internal/devices"
	"github.com/jahin-7/netshield/internal/dhcp"
	"github.com/jahin-7/netshield/internal/execx"
	"github.com/jahin-7/netshield/internal/firewall"
)

const usage = `usage: netshieldctl [--config FILE] [--qos FILE] [--diag FILE] [--dns FILE] [--ids FILE] [--corr FILE] [--response FILE] [--scan FILE] [--endpoint FILE] [--state-dir DIR] [--mode lab] <command>

commands:
  validate                      check the configuration
  plan                          print what apply would do (no changes)
  apply [--rollback-after D] [--auto-confirm]
                                apply; roll back unless confirmed within D
  confirm                       confirm a pending apply
  rollback                      restore the state recorded before apply
  status                        health-check the running gateway
  cleanup                       remove NetShield's nftables tables and stop DHCP
  dhcp start|stop               manage the LAN DHCP server
  devices scan|list|name MAC NAME|group MAC GROUP
  backup create FILE | restore FILE
  qos plan|apply [--rollback-after D] [--auto-confirm]|rollback|status|stats
  qos report DIR [--out FILE]   summarise benchmark runs in DIR
  diag run [--json]             measure, diagnose and save a snapshot
  diag history [--n N] | report [--out FILE]
  diag bufferbloat --server IP --yes [--duration D] [--scheduler NAME]
  dns plan|apply|rollback|stop|status | feeds | rule | ingest | queries | bypass | fp | audit
  ids plan|apply|rollback|stop|status | rules | ingest | events | suppress | audit
  corr ingest [--follow] | run | findings | explain ID | status | skew
  endpoint status | agents | events | serve | ingest | sync | secret | approve | revoke | audit
  scan status | engine | file | serve | token | list | show | rescan | release | delete | audit
  response status | block-ip | quarantine | block-domain | propose | list | approve | reject | lift | reconcile | release-all | audit
`

type app struct {
	cfgPath      string
	qosPath      string
	diagPath     string
	dnsPath      string
	idsPath      string
	corrPath     string
	respPath     string
	scanPath     string
	endpointPath string
	suricata     string
	unbound      string
	unboundCheck string
	stateDir     string
	out          io.Writer
	run          execx.Runner
}

func main() {
	os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr))
}

func realMain(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("netshieldctl", flag.ContinueOnError)
	fs.SetOutput(errOut)
	cfgPath := fs.String("config", "configs/lab.json", "configuration file")
	qosPath := fs.String("qos", "configs/qos-lab.json", "qos configuration file")
	diagPath := fs.String("diag", "configs/diag-lab.json", "diagnostics configuration file")
	dnsPath := fs.String("dns", "configs/dns-lab.json", "dns protection configuration file")
	idsPath := fs.String("ids", "configs/ids-lab.json", "ids configuration file")
	corrPath := fs.String("corr", "configs/corr-lab.json", "correlation configuration file")
	respPath := fs.String("response", "configs/response-lab.json", "response policy configuration file")
	scanPath := fs.String("scan", "configs/scan-lab.json", "file scanning configuration file")
	endpointPath := fs.String("endpoint", "configs/endpoint-lab.json", "endpoint telemetry configuration file")
	suricata := fs.String("suricata", "suricata", "suricata executable")
	unbound := fs.String("unbound", "unbound", "unbound executable")
	unboundCheck := fs.String("unbound-checkconf", "unbound-checkconf", "unbound-checkconf executable")
	stateDir := fs.String("state-dir", "", "state directory (required)")
	mode := fs.String("mode", "lab", "operating mode; only 'lab' exists in this phase")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *mode != "lab" {
		fmt.Fprintf(errOut, "mode %q is not available: physical interfaces are not permitted in this phase\n", *mode)
		return 2
	}
	if fs.NArg() == 0 || *stateDir == "" {
		fmt.Fprint(errOut, usage)
		return 2
	}
	a := &app{cfgPath: *cfgPath, qosPath: *qosPath, diagPath: *diagPath, dnsPath: *dnsPath, idsPath: *idsPath, corrPath: *corrPath, respPath: *respPath, scanPath: *scanPath, endpointPath: *endpointPath, suricata: *suricata, unbound: *unbound, unboundCheck: *unboundCheck, stateDir: *stateDir, out: out, run: execx.OS{}}
	if err := a.dispatch(context.Background(), fs.Args()); err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	return 0
}

func (a *app) loadConfig() (*config.Config, error) {
	c, err := config.Load(a.cfgPath)
	if err != nil {
		return nil, err
	}
	return c, c.Validate(config.LabPolicy())
}

func (a *app) dispatch(ctx context.Context, args []string) error {
	cmd, rest := args[0], args[1:]
	fw := &firewall.Manager{Run: a.run, StateDir: a.stateDir}
	switch cmd {
	case "validate":
		if _, err := a.loadConfig(); err != nil {
			return err
		}
		fmt.Fprintln(a.out, "configuration valid")
		return nil
	case "plan":
		c, err := a.loadConfig()
		if err != nil {
			return err
		}
		fmt.Fprint(a.out, fw.Plan(c))
		return nil
	case "apply":
		return a.apply(ctx, fw, rest)
	case "confirm":
		return os.WriteFile(filepath.Join(a.stateDir, "confirm"), nil, 0o600)
	case "rollback":
		return fw.Rollback(ctx)
	case "status":
		c, err := a.loadConfig()
		if err != nil {
			return err
		}
		if err := fw.Health(ctx, c); err != nil {
			return err
		}
		fmt.Fprintln(a.out, "healthy")
		return nil
	case "cleanup":
		if err := (&dhcp.Manager{Run: a.run, StateDir: a.stateDir}).Stop(); err != nil {
			return err
		}
		return fw.Cleanup(ctx)
	case "dhcp":
		return a.dhcp(ctx, rest)
	case "devices":
		return a.devices(ctx, rest)
	case "backup":
		return a.backup(rest)
	case "qos":
		return a.qos(ctx, rest)
	case "diag":
		return a.diag(ctx, rest)
	case "dns":
		return a.dns(ctx, rest)
	case "ids":
		return a.ids(ctx, rest)
	case "corr":
		return a.corr(ctx, rest)
	case "response":
		return a.response(ctx, rest)
	case "scan":
		return a.fileScan(ctx, rest)
	case "endpoint":
		return a.endpointCmd(ctx, rest)
	}
	return fmt.Errorf("unknown command %q\n%s", cmd, usage)
}

func (a *app) apply(ctx context.Context, fw *firewall.Manager, args []string) error {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	after := fs.Duration("rollback-after", 60*time.Second, "roll back unless confirmed within this time")
	auto := fs.Bool("auto-confirm", false, "confirm automatically when the health check passes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := a.loadConfig()
	if err != nil {
		return err
	}
	confirm := filepath.Join(a.stateDir, "confirm")
	_ = os.Remove(confirm)
	if err := fw.Apply(ctx, c); err != nil {
		return err
	}
	if err := fw.Health(ctx, c); err != nil {
		_ = fw.Rollback(ctx)
		return fmt.Errorf("health check failed, rolled back: %w", err)
	}
	if *auto {
		fmt.Fprintln(a.out, "applied and healthy")
		return nil
	}
	return a.waitConfirm(*after, fw.Rollback)
}

// waitConfirm gives the owner a window to confirm a change and rolls it back
// automatically if the window passes.
func (a *app) waitConfirm(after time.Duration, rollback func(context.Context) error) error {
	confirm := filepath.Join(a.stateDir, "confirm")
	fmt.Fprintf(a.out, "applied; run `netshieldctl confirm` within %s or it rolls back\n", after)
	deadline := time.Now().Add(after)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(confirm); err == nil {
			_ = os.Remove(confirm)
			fmt.Fprintln(a.out, "confirmed")
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err := rollback(context.Background()); err != nil {
		return fmt.Errorf("not confirmed and rollback failed: %w", err)
	}
	return errors.New("not confirmed in time; rolled back")
}

func (a *app) dhcp(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: dhcp start|stop")
	}
	m := &dhcp.Manager{Run: a.run, StateDir: a.stateDir, User: "root"}
	switch args[0] {
	case "start":
		c, err := a.loadConfig()
		if err != nil {
			return err
		}
		return m.Start(ctx, c)
	case "stop":
		return m.Stop()
	}
	return errors.New("usage: dhcp start|stop")
}

func (a *app) openStore() (*devices.Store, error) {
	if err := os.MkdirAll(a.stateDir, 0o700); err != nil {
		return nil, err
	}
	return devices.Open(filepath.Join(a.stateDir, "netshield.db"))
}

func (a *app) devices(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: devices scan|list|name MAC NAME|group MAC GROUP")
	}
	s, err := a.openStore()
	if err != nil {
		return err
	}
	defer s.Close()
	switch {
	case args[0] == "scan":
		c, err := a.loadConfig()
		if err != nil {
			return err
		}
		return a.scan(ctx, s, c)
	case args[0] == "list":
		devs, err := s.List()
		if err != nil {
			return err
		}
		enc := json.NewEncoder(a.out)
		enc.SetIndent("", "  ")
		return enc.Encode(devs)
	case args[0] == "name" && len(args) == 3:
		return s.SetName(args[1], args[2])
	case args[0] == "group" && len(args) == 3:
		return s.SetGroup(args[1], args[2])
	}
	return errors.New("usage: devices scan|list|name MAC NAME|group MAC GROUP")
}

func (a *app) scan(ctx context.Context, s *devices.Store, c *config.Config) error {
	now := time.Now()
	var obs []devices.Observation
	lm := &dhcp.Manager{StateDir: a.stateDir}
	if f, err := os.Open(lm.LeaseFile()); err == nil {
		leases, perr := devices.ParseLeases(f, now)
		f.Close()
		if perr != nil {
			return perr
		}
		obs = append(obs, leases...)
	}
	data, err := a.run.Run(ctx, "", "ip", "-j", "neigh", "show", "dev", c.LAN().Name)
	if err != nil {
		return err
	}
	if len(data) > 0 {
		neigh, err := devices.ParseNeighbours([]byte(data), c.LAN().Name)
		if err != nil {
			return err
		}
		obs = append(obs, neigh...)
	}
	if err := s.Observe(now, obs); err != nil {
		return err
	}
	fmt.Fprintf(a.out, "recorded %d observations\n", len(obs))
	return nil
}

func (a *app) backup(args []string) error {
	if len(args) != 2 {
		return errors.New("usage: backup create FILE | restore FILE")
	}
	s, err := a.openStore()
	if err != nil {
		return err
	}
	defer s.Close()
	switch args[0] {
	case "create":
		c, err := a.loadConfig()
		if err != nil {
			return err
		}
		devs, err := s.List()
		if err != nil {
			return err
		}
		return backup.Create(args[1], c, devs, time.Now())
	case "restore":
		b, err := backup.Load(args[1])
		if err != nil {
			return err
		}
		if err := b.Config.Validate(config.LabPolicy()); err != nil {
			return fmt.Errorf("backup configuration rejected: %w", err)
		}
		if err := s.Restore(b.Devices); err != nil {
			return err
		}
		data, err := json.MarshalIndent(b.Config, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(a.cfgPath, append(data, '\n'), 0o600); err != nil {
			return err
		}
		fmt.Fprintln(a.out, "restored configuration and device inventory; run apply to load it")
		return nil
	}
	return errors.New("usage: backup create FILE | restore FILE")
}
