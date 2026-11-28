package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/jahin-7/netshield/internal/execx"
)

// RemoteNode is a device on the tailnet. Only these fields are ever read from
// Tailscale's output: no keys, no login URLs.
type RemoteNode struct {
	Name     string    `json:"name"`
	DNSName  string    `json:"dns_name,omitempty"`
	OS       string    `json:"os,omitempty"`
	IPs      []string  `json:"ips,omitempty"`
	Online   bool      `json:"online"`
	LastSeen time.Time `json:"last_seen,omitempty"`
	Tags     []string  `json:"tags,omitempty"`
}

// RemoteCheck is one yes/no question about how remote access is set up.
type RemoteCheck struct {
	Name   string `json:"name"`
	State  string `json:"state"` // ok, warn, bad or unknown
	Detail string `json:"detail"`
}

// AccessEntry is one sign-in related audit record.
type AccessEntry struct {
	TS          time.Time `json:"ts"`
	User        string    `json:"user"`
	IP          string    `json:"ip"`
	Event       string    `json:"event"`
	TailnetUser string    `json:"tailnet_user,omitempty"`
}

// RemoteView is the remote access screen.
type RemoteView struct {
	Available bool          `json:"available"`
	Reason    string        `json:"reason,omitempty"`
	State     string        `json:"state,omitempty"`
	Self      *RemoteNode   `json:"self,omitempty"`
	Peers     []RemoteNode  `json:"peers"`
	Published []string      `json:"published"` // what Serve forwards to
	Checks    []RemoteCheck `json:"checks"`
	Access    []AccessEntry `json:"access"`
	AsOf      time.Time     `json:"as_of"`
}

type tsNode struct {
	HostName     string
	DNSName      string
	OS           string
	TailscaleIPs []string
	Online       bool
	LastSeen     time.Time
	Tags         []string
	KeyExpiry    *time.Time
}

func (n tsNode) view() RemoteNode {
	name := n.HostName
	if name == "" {
		name = strings.TrimSuffix(n.DNSName, ".")
	}
	r := RemoteNode{Name: name, DNSName: strings.TrimSuffix(n.DNSName, "."), OS: n.OS, IPs: n.TailscaleIPs, Online: n.Online, Tags: n.Tags}
	if n.LastSeen.Year() > 1 {
		r.LastSeen = n.LastSeen
	}
	return r
}

type tsStatus struct {
	BackendState string
	Self         tsNode
	Peer         map[string]tsNode
}

type tsServe struct {
	Web map[string]struct {
		Handlers map[string]struct{ Proxy string }
	}
	AllowFunnel map[string]bool
}

func (b *Backend) tailscaleBin() string {
	if b.Tailscale != "" {
		return b.Tailscale
	}
	return "tailscale"
}

// Remote reports the state of remote access. Tailscale not being installed or
// not running is a normal answer, not an error.
func (b *Backend) Remote(ctx context.Context, audit []AuditEntry) *RemoteView {
	v := &RemoteView{Peers: []RemoteNode{}, Published: []string{}, Checks: []RemoteCheck{}, Access: accessLog(audit), AsOf: b.now()}
	run := b.Run
	if run == nil {
		run = execx.OS{}
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	out, err := run.Run(ctx, "", b.tailscaleBin(), "status", "--json")
	if err != nil {
		v.Reason = "Tailscale is not installed, not running, or not reachable by the NetShield service."
		v.Checks = append(v.Checks, RemoteCheck{Name: "Tailscale is running", State: "bad", Detail: "no answer from the tailscale command"})
		return v
	}
	var st tsStatus
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		v.Reason = "Tailscale's answer could not be read."
		return v
	}
	v.Available, v.State = true, st.BackendState
	self := st.Self.view()
	v.Self = &self
	for _, p := range st.Peer {
		v.Peers = append(v.Peers, p.view())
	}
	sort.Slice(v.Peers, func(i, j int) bool { return v.Peers[i].Name < v.Peers[j].Name })

	c := func(name, state, detail string) {
		v.Checks = append(v.Checks, RemoteCheck{Name: name, State: state, Detail: detail})
	}
	if st.BackendState == "Running" {
		c("Tailscale is running", "ok", "connected to the tailnet")
	} else {
		c("Tailscale is running", "bad", "state is "+st.BackendState)
	}

	var sv tsServe
	sout, serr := run.Run(ctx, "", b.tailscaleBin(), "serve", "status", "--json")
	if serr == nil && strings.TrimSpace(sout) != "" {
		serr = json.Unmarshal([]byte(sout), &sv)
	}
	if serr != nil {
		c("Funnel is off", "unknown", "could not read the Serve configuration")
		c("Dashboard is published privately", "unknown", "could not read the Serve configuration")
	} else {
		funnel := false
		for _, on := range sv.AllowFunnel {
			funnel = funnel || on
		}
		if funnel {
			c("Funnel is off", "bad", "Funnel is ON: part of this server is reachable from the public internet. Run `tailscale funnel reset`.")
		} else {
			c("Funnel is off", "ok", "nothing is published to the public internet")
		}
		bad := ""
		for _, w := range sv.Web {
			for _, h := range w.Handlers {
				if h.Proxy == "" {
					continue
				}
				v.Published = append(v.Published, h.Proxy)
				if u, err := url.Parse(h.Proxy); err != nil || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost" && u.Hostname() != "::1") {
					bad = h.Proxy
				}
			}
		}
		sort.Strings(v.Published)
		switch {
		case bad != "":
			c("Dashboard is published privately", "bad", "Serve forwards to "+bad+", which is not a loopback address")
		case len(v.Published) == 0:
			c("Dashboard is published privately", "warn", "Serve is not publishing anything yet")
		default:
			c("Dashboard is published privately", "ok", "Serve forwards to "+strings.Join(v.Published, ", ")+" only")
		}
	}

	switch {
	case st.Self.KeyExpiry == nil:
		c("Server key does not expire silently", "ok", "key expiry is disabled for this device (a tagged server)")
	case st.Self.KeyExpiry.Sub(b.now()) < 30*24*time.Hour:
		c("Server key does not expire silently", "warn", fmt.Sprintf("the key expires %s; remote access stops then", st.Self.KeyExpiry.Format("2006-01-02")))
	default:
		c("Server key does not expire silently", "ok", "the key expires "+st.Self.KeyExpiry.Format("2006-01-02"))
	}
	tagged := false
	for _, t := range st.Self.Tags {
		tagged = tagged || t == "tag:netshield-server"
	}
	if tagged {
		c("Server uses the restricted tag", "ok", "tag:netshield-server")
	} else {
		c("Server uses the restricted tag", "warn", "the access policy in deploy/tailscale only protects a server tagged tag:netshield-server")
	}
	return v
}

var accessEvents = map[string]bool{"login": true, "login-failed": true, "login-refused": true, "account-locked": true, "remote-access": true, "logout": true}

func accessLog(entries []AuditEntry) []AccessEntry {
	out := []AccessEntry{}
	for _, e := range entries {
		if !accessEvents[e.Event] {
			continue
		}
		a := AccessEntry{TS: e.Time, User: e.User, IP: e.IP, Event: e.Event}
		if e.Event == "remote-access" {
			var d struct {
				TailnetUser string `json:"tailnet_user"`
			}
			_ = json.Unmarshal(e.Detail, &d)
			a.TailnetUser = d.TailnetUser
		}
		out = append(out, a)
		if len(out) >= 50 {
			break
		}
	}
	return out
}

func (s *Server) remoteRoutes() {
	s.mux.HandleFunc("GET /api/v1/remote", s.adminRead(func(w http.ResponseWriter, r *http.Request, u *Session) {
		log, err := s.Auth.AuditLog(500)
		if err != nil {
			serverError(w, r, err)
			return
		}
		writeJSON(w, 200, s.Backend.Remote(r.Context(), log))
	}))
}
