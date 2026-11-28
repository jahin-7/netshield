package api

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jahin-7/netshield/internal/execx"
)

const tsRunning = `{"BackendState":"Running","AuthURL":"https://login.tailscale.com/a/SECRETLOGIN","Self":{"HostName":"netshield","DNSName":"netshield.tail1234.ts.net.","OS":"linux","TailscaleIPs":["100.100.1.1"],"Online":true,"Tags":["tag:netshield-server"],"KeyExpiry":null,"PublicKey":"nodekey:SECRETKEY"},
 "Peer":{"nodekey:aaa":{"HostName":"pixel","DNSName":"pixel.tail1234.ts.net.","OS":"android","TailscaleIPs":["100.100.1.2"],"Online":true,"LastSeen":"2027-01-15T07:59:00Z"},"nodekey:bbb":{"HostName":"desktop","OS":"windows","Online":false,"LastSeen":"0001-01-01T00:00:00Z"}}}`

func fakeTS(status, serve string, serveErr error) *execx.Fake {
	return &execx.Fake{Handler: func(c execx.Call) (string, error) {
		if len(c.Args) > 0 && c.Args[0] == "serve" {
			return serve, serveErr
		}
		if status == "" {
			return "", errors.New("not running")
		}
		return status, nil
	}}
}

func remoteView(t *testing.T, r *rig, f *execx.Fake) (RemoteView, string) {
	t.Helper()
	r.srv.Backend.Run = f
	sec := r.user("alice", RoleAdmin, adminPW)
	c := r.login("alice", adminPW, sec)
	w := r.do(c, "GET", "/api/v1/remote", nil, nil)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var v RemoteView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v, w.Body.String()
}

func check(v RemoteView, name string) RemoteCheck {
	for _, c := range v.Checks {
		if c.Name == name {
			return c
		}
	}
	return RemoteCheck{State: "missing"}
}

func TestRemoteHealthyAndNeverLeaksKeys(t *testing.T) {
	r := newRig(t)
	serve := `{"TCP":{"443":{"HTTPS":true}},"Web":{"netshield.tail1234.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:8480"}}}}}`
	v, body := remoteView(t, r, fakeTS(tsRunning, serve, nil))
	if !v.Available || v.State != "Running" || v.Self.Name != "netshield" || len(v.Peers) != 2 {
		t.Fatalf("%+v", v)
	}
	for _, name := range []string{"Tailscale is running", "Funnel is off", "Dashboard is published privately", "Server key does not expire silently", "Server uses the restricted tag"} {
		if c := check(v, name); c.State != "ok" {
			t.Errorf("%s: %+v", name, c)
		}
	}
	for _, secret := range []string{"SECRETLOGIN", "SECRETKEY", "nodekey", "AuthURL", "PublicKey"} {
		if strings.Contains(body, secret) {
			t.Errorf("the response contains %q", secret)
		}
	}
	if v.Peers[0].Name != "desktop" || !v.Peers[0].LastSeen.IsZero() {
		t.Errorf("peers %+v", v.Peers)
	}
}

func TestRemoteFunnelAndPublicProxyAreFlagged(t *testing.T) {
	r := newRig(t)
	serve := `{"Web":{"h:443":{"Handlers":{"/":{"Proxy":"http://192.168.1.5:8480"}}}},"AllowFunnel":{"h:443":true}}`
	v, _ := remoteView(t, r, fakeTS(tsRunning, serve, nil))
	if c := check(v, "Funnel is off"); c.State != "bad" || !strings.Contains(c.Detail, "tailscale funnel reset") {
		t.Errorf("funnel: %+v", c)
	}
	if c := check(v, "Dashboard is published privately"); c.State != "bad" {
		t.Errorf("non-loopback target: %+v", c)
	}
}

func TestRemoteNotInstalledOrStoppedIsAnAnswerNotAnError(t *testing.T) {
	r := newRig(t)
	v, _ := remoteView(t, r, fakeTS("", "", nil))
	if v.Available || v.Reason == "" || check(v, "Tailscale is running").State != "bad" {
		t.Fatalf("%+v", v)
	}
	r2 := newRig(t)
	stopped := strings.Replace(tsRunning, `"Running"`, `"Stopped"`, 1)
	v2, _ := remoteView(t, r2, fakeTS(stopped, `{}`, nil))
	if check(v2, "Tailscale is running").State != "bad" || check(v2, "Dashboard is published privately").State != "warn" {
		t.Fatalf("%+v", v2.Checks)
	}
	r3 := newRig(t)
	v3, _ := remoteView(t, r3, fakeTS(tsRunning, "", errors.New("serve unreadable")))
	if check(v3, "Funnel is off").State != "unknown" {
		t.Errorf("an unreadable Serve config must not count as safe: %+v", v3.Checks)
	}
}

func TestRemoteKeyExpiryWarning(t *testing.T) {
	r := newRig(t)
	soon := strings.Replace(tsRunning, `"KeyExpiry":null`, `"KeyExpiry":"`+r.now.Add(10*24*3600e9).Format("2006-01-02T15:04:05Z")+`"`, 1)
	v, _ := remoteView(t, r, fakeTS(soon, `{}`, nil))
	if check(v, "Server key does not expire silently").State != "warn" {
		t.Fatalf("%+v", check(v, "Server key does not expire silently"))
	}
}

func TestRemoteIsAdminOnlyAndShowsAccessLog(t *testing.T) {
	r := newRig(t)
	r.srv.Backend.Run = fakeTS(tsRunning, `{}`, nil)
	asec := r.user("alice", RoleAdmin, adminPW)
	vsec := r.user("victor", RoleViewer, viewerPW)
	viewer := r.login("victor", viewerPW, vsec)
	if w := r.do(viewer, "GET", "/api/v1/remote", nil, nil); w.Code != 403 {
		t.Fatalf("viewer saw the tailnet: %d", w.Code)
	}
	r.auth.Audit("alice", RoleAdmin, "100.64.0.9", "remote-access", map[string]string{"tailnet_user": "owner@example.com"})
	admin := r.login("alice", adminPW, asec)
	w := r.do(admin, "GET", "/api/v1/remote", nil, nil)
	var v RemoteView
	json.Unmarshal(w.Body.Bytes(), &v)
	found := false
	for _, a := range v.Access {
		found = found || (a.Event == "remote-access" && a.IP == "100.64.0.9" && a.TailnetUser == "owner@example.com")
	}
	if !found {
		t.Fatalf("access log %+v", v.Access)
	}
}
