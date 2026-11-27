// Package endpoint is NetShield's adapter for Wazuh endpoint alerts. It
// receives alerts pushed by a Wazuh manager (authenticated webhook) or read
// from an alerts.json file, keeps only the security events it is configured to
// need, maps each approved agent to a NetShield device, and tracks agent
// health. It has no code that sends commands to agents or managers: the only
// manager API calls it can make are read-only.
package endpoint

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
)

// Config is the endpoint adapter configuration.
type Config struct {
	Version            int      `json:"version"`
	Listen             string   `json:"listen,omitempty"`   // webhook receiver host:port
	TLSCert            string   `json:"tls_cert,omitempty"` // required unless Listen is loopback
	TLSKey             string   `json:"tls_key,omitempty"`
	SecretFile         string   `json:"secret_file"`      // shared HMAC secret, mode 0600
	MaxSkewSeconds     int      `json:"max_skew_seconds"` // allowed clock difference on a webhook
	MaxBodyBytes       int64    `json:"max_body_bytes"`
	MinLevel           int      `json:"min_level"`           // ignore alerts below this Wazuh level
	Groups             []string `json:"groups"`              // keep only alerts in one of these rule groups (empty: all)
	StaleAfterSeconds  int      `json:"stale_after_seconds"` // an approved agent silent this long is stale
	RetentionDays      int      `json:"retention_days"`
	IgnoreManagerAlert bool     `json:"ignore_manager_alerts"` // agent 000 is the manager itself
	API                *API     `json:"manager_api,omitempty"`
}

// API configures read-only access to the Wazuh manager's REST API.
type API struct {
	URL         string `json:"url"`                   // https://host:55000
	CredsFile   string `json:"credentials_file"`      // JSON {"user":...,"password":...}, mode 0600
	CAFile      string `json:"ca_file"`               // the manager's certificate (or its CA): always verified
	ServerName  string `json:"server_name,omitempty"` // TLS name to verify, if not the URL's host
	PollSeconds int    `json:"poll_seconds"`
}

// LoadConfig reads a configuration file, rejecting unknown fields. That
// includes any attempt to configure active response: no such field exists.
func LoadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	return &c, c.Validate()
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	return err == nil && ip != nil && ip.IsLoopback()
}

// Validate checks ranges. A receiver that is reachable beyond loopback must
// use TLS.
func (c *Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported endpoint config version %d", c.Version)
	}
	if c.SecretFile == "" || !filepath.IsAbs(c.SecretFile) {
		return fmt.Errorf("secret_file must be an absolute path")
	}
	if c.Listen != "" {
		host, _, err := net.SplitHostPort(c.Listen)
		if err != nil || net.ParseIP(host) == nil {
			return fmt.Errorf("listen %q must be an IP address and port", c.Listen)
		}
		if ip := net.ParseIP(host); ip.IsUnspecified() {
			return fmt.Errorf("listen %q: bind a specific address, not every interface", c.Listen)
		}
		if !isLoopback(c.Listen) && (c.TLSCert == "" || c.TLSKey == "") {
			return fmt.Errorf("listen %q is not loopback: tls_cert and tls_key are required", c.Listen)
		}
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return fmt.Errorf("tls_cert and tls_key go together")
	}
	if c.MaxSkewSeconds < 1 || c.MaxSkewSeconds > 3600 {
		return fmt.Errorf("max_skew_seconds %d out of range 1..3600", c.MaxSkewSeconds)
	}
	if c.MaxBodyBytes < 1024 || c.MaxBodyBytes > 8<<20 {
		return fmt.Errorf("max_body_bytes %d out of range 1024..8388608", c.MaxBodyBytes)
	}
	if c.MinLevel < 0 || c.MinLevel > 15 {
		return fmt.Errorf("min_level %d out of range 0..15", c.MinLevel)
	}
	if c.StaleAfterSeconds < 60 || c.StaleAfterSeconds > 30*86400 {
		return fmt.Errorf("stale_after_seconds %d out of range 60..2592000", c.StaleAfterSeconds)
	}
	if c.RetentionDays < 1 || c.RetentionDays > 3650 {
		return fmt.Errorf("retention_days %d out of range 1..3650", c.RetentionDays)
	}
	if a := c.API; a != nil {
		if a.URL == "" || a.CredsFile == "" || a.CAFile == "" {
			return fmt.Errorf("manager_api needs url, credentials_file and ca_file (certificate verification is not optional)")
		}
		if len(a.URL) < 9 || a.URL[:8] != "https://" {
			return fmt.Errorf("manager_api.url must be https://")
		}
		if a.PollSeconds < 10 || a.PollSeconds > 86400 {
			return fmt.Errorf("manager_api.poll_seconds %d out of range 10..86400", a.PollSeconds)
		}
	}
	return nil
}
