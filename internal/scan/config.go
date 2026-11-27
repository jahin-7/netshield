// Package scan is NetShield's controlled file-scanning service. Uploaded
// bytes are streamed into a private staging directory, hashed, typed and
// scanned by ClamAV (through clamd's documented INSTREAM protocol) and,
// optionally, by an explicitly pinned YARA ruleset. Files are never executed,
// never deleted automatically and never released without an explicit approval.
package scan

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
)

// Config is the scanning service configuration.
type Config struct {
	Version        int      `json:"version"`
	DataDir        string   `json:"data_dir,omitempty"` // where all scan data lives; default <state-dir>/scan
	RequireNoExec  bool     `json:"require_noexec"`     // refuse to start unless DataDir is on a noexec,nosuid,nodev mount
	MaxBytes       int64    `json:"max_bytes"`          // largest accepted upload
	RatePerMinute  int      `json:"rate_per_minute"`    // accepted or rejected uploads per minute, all clients
	TimeoutSeconds int      `json:"timeout_seconds"`    // per-scan time limit
	MaxConcurrent  int      `json:"max_concurrent"`
	Listen         string   `json:"listen"` // loopback host:port for the HTTP endpoint
	RejectTypes    []string `json:"reject_types,omitempty"`
	Engine         Engine   `json:"engine"`
	Yara           *Yara    `json:"yara,omitempty"`
}

// Engine configures the ClamAV daemon that NetShield starts on demand.
type Engine struct {
	Binary          string `json:"binary"`            // clamd executable
	DatabaseDir     string `json:"database_dir"`      // signature directory
	Autostart       bool   `json:"autostart"`         // start clamd when a scan needs it
	IdleStopSeconds int    `json:"idle_stop_seconds"` // serve: stop clamd after this long idle (0 = never)
	StartSeconds    int    `json:"start_seconds"`     // how long to wait for the signature database to load
}

// Yara configures optional YARA scanning with a pinned ruleset.
type Yara struct {
	Binary string `json:"binary"`
	Rules  string `json:"rules"`  // path to the rules file
	SHA256 string `json:"sha256"` // the ruleset must match this hash
}

// LoadConfig reads a configuration file, rejecting unknown fields.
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

// Validate checks ranges. The endpoint may only listen on loopback.
func (c *Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported scan config version %d", c.Version)
	}
	if c.RequireNoExec && !filepath.IsAbs(c.DataDir) {
		return fmt.Errorf("require_noexec needs data_dir to be an absolute path: the store must be on a known mount")
	}
	if c.DataDir != "" && !filepath.IsAbs(c.DataDir) {
		return fmt.Errorf("data_dir %q must be absolute", c.DataDir)
	}
	if c.MaxBytes < 1024 || c.MaxBytes > 1<<30 {
		return fmt.Errorf("max_bytes %d out of range 1024..1073741824", c.MaxBytes)
	}
	if c.RatePerMinute < 1 || c.RatePerMinute > 6000 {
		return fmt.Errorf("rate_per_minute %d out of range 1..6000", c.RatePerMinute)
	}
	if c.TimeoutSeconds < 1 || c.TimeoutSeconds > 3600 {
		return fmt.Errorf("timeout_seconds %d out of range 1..3600", c.TimeoutSeconds)
	}
	if c.MaxConcurrent < 1 || c.MaxConcurrent > 16 {
		return fmt.Errorf("max_concurrent %d out of range 1..16", c.MaxConcurrent)
	}
	if c.Listen != "" {
		host, _, err := net.SplitHostPort(c.Listen)
		ip := net.ParseIP(host)
		if err != nil || ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("listen %q must be a loopback address and port", c.Listen)
		}
	}
	if c.Engine.Binary == "" || c.Engine.DatabaseDir == "" {
		return fmt.Errorf("engine.binary and engine.database_dir are required")
	}
	if c.Engine.StartSeconds < 1 || c.Engine.StartSeconds > 900 {
		return fmt.Errorf("engine.start_seconds %d out of range 1..900", c.Engine.StartSeconds)
	}
	if c.Engine.IdleStopSeconds < 0 {
		return fmt.Errorf("engine.idle_stop_seconds must not be negative")
	}
	if y := c.Yara; y != nil {
		if y.Binary == "" || y.Rules == "" || len(y.SHA256) != 64 {
			return fmt.Errorf("yara needs binary, rules and a 64-character sha256")
		}
	}
	return nil
}
