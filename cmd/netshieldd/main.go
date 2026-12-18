// Command netshieldd is the NetShield control-plane daemon. It serves the
// dashboard's API on a loopback address and manages dashboard accounts.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jahin-7/netshield/internal/api"
	"github.com/jahin-7/netshield/internal/execx"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `usage: netshieldd [flags] serve
       netshieldd [flags] user add NAME --role admin|viewer [--generate]   (password from stdin, or generated and printed once)
       netshieldd [flags] reports-due                                      (build scheduled reports that are due and not yet built; run by a timer)
       netshieldd [flags] notify-run                                       (submit new alerts, retry failed pushes, send the quiet-hours digest; run by a timer)
       netshieldd [flags] config-check | doctor | audit-verify                            (validate every configuration file; check secret-file permissions; change nothing)
       netshieldd [flags] backup | backup-copy | restore-test              (encrypted nightly backup, weekly copy, and a restore drill; run by timers)
       netshieldd [flags] user list | passwd NAME | totp NAME | disable NAME | enable NAME

serve flags: --listen 127.0.0.1:8480 --web DIR --cookie-secure=false
the dashboard only listens on a loopback address; publish it with a private overlay (Tailscale Serve)`

func run(args []string, out *os.File) int {
	fs := flag.NewFlagSet("netshieldd", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	showVersion := fs.Bool("version", false, "print version and exit")
	stateDir := fs.String("state-dir", "", "state directory")
	gw := fs.String("config", "configs/lab.json", "gateway configuration file")
	be := &api.Backend{Run: execx.OS{}}
	fs.StringVar(&be.NotifyPath, "notify", "configs/notify-lab.json", "notification configuration file")
	fs.StringVar(&be.BackupPath, "backup", "configs/backup-lab.json", "encrypted backup configuration file")
	fs.StringVar(&be.QoSPath, "qos", "configs/qos-lab.json", "qos configuration file")
	fs.StringVar(&be.DiagPath, "diag", "configs/diag-lab.json", "diagnostics configuration file")
	fs.StringVar(&be.DNSPath, "dns", "configs/dns-lab.json", "dns protection configuration file")
	fs.StringVar(&be.IDSPath, "ids", "configs/ids-lab.json", "ids configuration file")
	fs.StringVar(&be.CorrPath, "corr", "configs/corr-lab.json", "correlation configuration file")
	fs.StringVar(&be.RespPath, "response", "configs/response-lab.json", "response policy configuration file")
	fs.StringVar(&be.ScanPath, "scan", "configs/scan-lab.json", "file scanning configuration file")
	fs.StringVar(&be.EndpointPath, "endpoint", "configs/endpoint-lab.json", "endpoint telemetry configuration file")
	fs.StringVar(&be.Tailscale, "tailscale", "tailscale", "tailscale executable (read-only status queries)")
	fs.StringVar(&be.Suricata, "suricata", "suricata", "suricata executable")
	fs.StringVar(&be.Unbound, "unbound", "unbound", "unbound executable")
	fs.StringVar(&be.UnboundCheck, "unbound-checkconf", "unbound-checkconf", "unbound-checkconf executable")
	fs.StringVar(&be.ReportTZ, "report-tz", api.DefaultReportTZ, "timezone used to display and schedule reports (data stays UTC)")
	listen := fs.String("listen", "127.0.0.1:8480", "listen address (loopback only)")
	web := fs.String("web", "", "directory with the built dashboard")
	secure := fs.Bool("cookie-secure", true, "mark the session cookie Secure (turn off only for plain-HTTP loopback testing)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(out, version)
		return 0
	}
	if fs.NArg() == 0 || *stateDir == "" {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	be.StateDir, be.Gateway = *stateDir, *gw
	// config-check only reads configuration. It must not create or open anything in the state directory:
	// the upgrade script runs it as root, and a root-owned database file there would break the service.
	if fs.Arg(0) == "config-check" {
		cs := be.ConfigChecks()
		printChecks(out, cs)
		if api.Bad(cs) {
			fmt.Fprintln(os.Stderr, "error: a configuration file is invalid; nothing was changed")
			return 1
		}
		return 0
	}
	if err := os.MkdirAll(*stateDir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	auth, err := api.OpenAuth(filepath.Join(*stateDir, "dashboard.db"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer auth.Close()
	api.Version = version
	if fs.Arg(0) == "serve" && fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "error: flags go before the command: netshieldd [flags] serve")
		return 2
	}
	switch fs.Arg(0) {
	case "serve":
		err = serve(auth, be, *listen, *web, *secure)
	case "reports-due":
		var made []string
		made, err = be.RunDueReports()
		for _, id := range made {
			fmt.Fprintln(out, "built", id)
		}
		if err == nil && len(made) == 0 {
			fmt.Fprintln(out, "no reports due")
		}
	case "notify-run":
		var n int
		n, err = be.NotifyRun(context.Background())
		if err == nil {
			fmt.Fprintf(out, "%d new alert(s) recorded\n", n)
		}
	case "backup":
		err = be.RunBackup(context.Background())
	case "backup-copy":
		err = be.RunBackupCopy(context.Background())
	case "restore-test":
		err = be.RestoreTest(context.Background())
		if err == nil {
			fmt.Fprintln(out, "restore test passed")
		}
	case "audit-verify":
		var n int
		var head string
		if n, head, err = auth.AuditVerify(); err == nil {
			fmt.Fprintf(out, "audit log intact: %d chained rows, head %s\n", n, head)
		}
	case "doctor":
		cs := append(be.ConfigChecks(), be.Doctor()...)
		if n, _, aerr := auth.AuditVerify(); aerr != nil {
			cs = append(cs, api.Check{Name: "audit log", State: "bad", Detail: aerr.Error()})
		} else {
			cs = append(cs, api.Check{Name: "audit log", State: "ok", Detail: fmt.Sprintf("%d chained rows verify", n)})
		}
		printChecks(out, cs)
		if api.Bad(cs) {
			err = errors.New("one or more checks failed")
		}
	case "user":
		err = userCmd(auth, fs.Args()[1:], out)
	default:
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

// printChecks writes one line per check: state, name, detail.
func printChecks(out *os.File, cs []api.Check) {
	for _, c := range cs {
		fmt.Fprintf(out, "%-14s %-26s %s\n", c.State, c.Name, c.Detail)
	}
}

// loopbackOnly refuses anything that is not a loopback address, so the
// dashboard cannot be published on the LAN or the internet by mistake.
func loopbackOnly(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if host == "localhost" {
		return nil
	}
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing to listen on %q: the dashboard binds loopback only and is published through the private overlay", addr)
	}
	return nil
}

func serve(auth *api.Auth, be *api.Backend, listen, web string, secure bool) error {
	if err := loopbackOnly(listen); err != nil {
		return err
	}
	if web != "" {
		if st, err := os.Stat(filepath.Join(web, "index.html")); err != nil || st.IsDir() {
			return fmt.Errorf("--web %s has no index.html (run `npm run build` in apps/dashboard)", web)
		}
	}
	srv := api.NewServer(auth, be, api.Config{WebDir: web, CookieSecure: secure})
	hs := &http.Server{Addr: listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 5 * time.Minute, WriteTimeout: 5 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				auth.PruneSessions()
			}
		}
	}()
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServe() }()
	fmt.Fprintf(os.Stderr, "netshieldd %s listening on %s\n", version, listen)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return hs.Shutdown(sctx)
	}
}

func readLine(r io.Reader) (string, error) {
	s, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && s != "") {
		return "", errors.New("no password on stdin")
	}
	return strings.TrimRight(s, "\r\n"), nil
}

func generatePassword() (string, error) {
	const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b), nil
}

func userCmd(auth *api.Auth, args []string, out *os.File) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	name := ""
	if len(args) > 1 {
		name = args[1]
	}
	switch args[0] {
	case "list":
		us, err := auth.Users()
		if err != nil {
			return err
		}
		for _, u := range us {
			state := "enabled"
			if !u.Enabled {
				state = "disabled"
			} else if u.Locked {
				state = "locked"
			}
			last := "never"
			if !u.LastLogin.IsZero() {
				last = u.LastLogin.Format(time.RFC3339)
			}
			fmt.Fprintf(out, "%-20s %-7s %-9s last login %s\n", u.Name, u.Role, state, last)
		}
		return nil
	case "add", "passwd":
		if name == "" {
			return errors.New(usage)
		}
		fs := flag.NewFlagSet("user "+args[0], flag.ContinueOnError)
		role := fs.String("role", "", "admin or viewer")
		gen := fs.Bool("generate", false, "generate a password and print it once")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		pw := ""
		var err error
		if *gen {
			if pw, err = generatePassword(); err != nil {
				return err
			}
		} else if pw, err = readLine(os.Stdin); err != nil {
			return err
		}
		if args[0] == "passwd" {
			if err := auth.SetPassword(name, pw); err != nil {
				return err
			}
			auth.Audit("owner", "", "local", "password-changed", map[string]string{"account": name})
			fmt.Fprintf(out, "password changed for %s; their sessions were ended\n", name)
		} else {
			secret, err := auth.AddUser(name, *role, pw)
			if err != nil {
				return err
			}
			auth.Audit("owner", "", "local", "user-added", map[string]string{"account": name, "role": *role})
			fmt.Fprintf(out, "account %s (%s) created\n", name, *role)
			printTOTP(out, name, secret)
		}
		if *gen {
			fmt.Fprintf(out, "password (shown once): %s\n", pw)
		}
		return nil
	case "totp":
		if name == "" {
			return errors.New(usage)
		}
		secret, err := auth.ResetTOTP(name)
		if err != nil {
			return err
		}
		auth.Audit("owner", "", "local", "totp-reset", map[string]string{"account": name})
		printTOTP(out, name, secret)
		return nil
	case "disable", "enable":
		if name == "" {
			return errors.New(usage)
		}
		if err := auth.SetEnabled(name, args[0] == "enable"); err != nil {
			return err
		}
		auth.Audit("owner", "", "local", "user-"+args[0], map[string]string{"account": name})
		fmt.Fprintf(out, "%s %sd\n", name, args[0])
		return nil
	}
	return errors.New(usage)
}

func printTOTP(out *os.File, name, secret string) {
	fmt.Fprintf(out, "authenticator secret (shown once): %s\n", secret)
	fmt.Fprintf(out, "authenticator URI: %s\n", api.TOTPURI("NetShield", name, secret))
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}
