package endpoint

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// writeJSON is shared by the receiver.
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// ManagerAPI is a read-only client for the Wazuh manager's REST API. A
// transport guard refuses every request except the login call and reads of the
// agent list, so no response command (such as Wazuh active response, which is a
// PUT) can be sent even by mistake.
type ManagerAPI struct {
	cfg    *API
	client *http.Client
	mu     sync.Mutex
	token  string
	expiry time.Time
}

type guard struct{ next http.RoundTripper }

var errReadOnly = errors.New("refused: the NetShield endpoint adapter only reads from the Wazuh manager")

func (g guard) RoundTrip(r *http.Request) (*http.Response, error) {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPost && p == "/security/user/authenticate":
	case r.Method == http.MethodGet && (p == "/agents" || p == "/manager/info"):
	default:
		return nil, fmt.Errorf("%w (%s %s)", errReadOnly, r.Method, p)
	}
	return g.next.RoundTrip(r)
}

// credentials reads the API login. A file that others can read is refused.
func credentials(path string) (user, pass string, err error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", "", err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", "", fmt.Errorf("%s is readable by others (mode %o); run chmod 600", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	var raw struct {
		User     string `json:"user"`
		Password string `json:"password"`
	}
	if err := dec.Decode(&raw); err != nil || raw.User == "" || raw.Password == "" {
		return "", "", fmt.Errorf("%s must be JSON with user and password", path)
	}
	return raw.User, raw.Password, nil
}

// NewManagerAPI builds the client. The manager's certificate is always
// verified against ca_file.
func NewManagerAPI(c *API) (*ManagerAPI, error) {
	ca, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("%s holds no certificate", c.CAFile)
	}
	if _, _, err := credentials(c.CredsFile); err != nil {
		return nil, err
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, ServerName: c.ServerName}, ResponseHeaderTimeout: 15 * time.Second}
	return &ManagerAPI{cfg: c, client: &http.Client{Transport: guard{tr}, Timeout: 30 * time.Second}}, nil
}

func (m *ManagerAPI) login(ctx context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.token != "" && time.Now().Before(m.expiry) {
		return m.token, nil
	}
	user, pass, err := credentials(m.cfg.CredsFile)
	if err != nil {
		return "", err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(m.cfg.URL, "/")+"/security/user/authenticate?raw=true", nil)
	req.SetBasicAuth(user, pass)
	resp, err := m.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("manager login failed: HTTP %d", resp.StatusCode)
	}
	m.token, m.expiry = strings.TrimSpace(string(b)), time.Now().Add(10*time.Minute)
	return m.token, nil
}

// Agents lists the manager's agents.
func (m *ManagerAPI) Agents(ctx context.Context) ([]APIInfo, error) {
	tok, err := m.login(ctx)
	if err != nil {
		return nil, err
	}
	q := url.Values{"limit": {"500"}, "select": {"id,name,ip,status,lastKeepAlive,os.name,os.version,version"}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(m.cfg.URL, "/")+"/agents?"+q.Encode(), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 {
		m.mu.Lock()
		m.token = ""
		m.mu.Unlock()
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("agent list failed: HTTP %d", resp.StatusCode)
	}
	var doc struct {
		Data struct {
			Items []struct {
				ID            string `json:"id"`
				Name          string `json:"name"`
				IP            string `json:"ip"`
				Status        string `json:"status"`
				LastKeepAlive string `json:"lastKeepAlive"`
				Version       string `json:"version"`
				OS            struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				} `json:"os"`
			} `json:"affected_items"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("agent list: %w", err)
	}
	var out []APIInfo
	for _, it := range doc.Data.Items {
		if !safeToken(it.ID) {
			continue
		}
		a := APIInfo{ID: it.ID, Name: clip(it.Name, 100), IP: clip(it.IP, 45), Status: clip(it.Status, 20),
			Version: clip(it.Version, 40), OS: clip(strings.TrimSpace(it.OS.Name+" "+it.OS.Version), 80)}
		if t, err := time.Parse(time.RFC3339, it.LastKeepAlive); err == nil {
			a.LastKeepAlive = t.UTC()
		}
		out = append(out, a)
	}
	return out, nil
}
