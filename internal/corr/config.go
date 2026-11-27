package corr

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Config is the correlation configuration.
type Config struct {
	Version          int              `json:"version"`
	EVEPath          string           `json:"eve_path,omitempty"`     // defaults to the IDS sensor's log
	ZeekDir          string           `json:"zeek_dir,omitempty"`     // directory of Zeek JSON logs
	WindowSec        int              `json:"window_seconds"`         // context window around an alert
	SkewToleranceSec int              `json:"skew_tolerance_seconds"` // records further in the future are flagged
	SkewMS           map[string]int64 `json:"skew_ms,omitempty"`      // per-source correction added to timestamps
	LargeUploadBytes int64            `json:"large_upload_bytes"`
	BenignDomains    []string         `json:"benign_domains,omitempty"` // suffixes of known update hosts
	BatchSize        int              `json:"batch_size"`
	RetentionDays    int              `json:"retention_days"`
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
	return &c, nil
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported correlation config version %d", c.Version)
	}
	for name, v := range map[string][3]int{
		"window_seconds": {c.WindowSec, 5, 3600}, "skew_tolerance_seconds": {c.SkewToleranceSec, 0, 3600},
		"batch_size": {c.BatchSize, 1, 10_000}, "retention_days": {c.RetentionDays, 1, 365},
	} {
		if v[0] < v[1] || v[0] > v[2] {
			return fmt.Errorf("%s %d must be between %d and %d", name, v[0], v[1], v[2])
		}
	}
	if c.LargeUploadBytes < 1<<10 {
		return fmt.Errorf("large_upload_bytes must be at least 1024")
	}
	for src, ms := range c.SkewMS {
		if src != SourceEVE && src != SourceZeek {
			return fmt.Errorf("skew_ms: unknown source %q", src)
		}
		if ms < -3_600_000 || ms > 3_600_000 {
			return fmt.Errorf("skew_ms for %s must be within one hour", src)
		}
	}
	for _, d := range c.BenignDomains {
		if d == "" || strings.ContainsAny(d, " /*") || !strings.Contains(d, ".") {
			return fmt.Errorf("benign domain %q must be a plain suffix such as ubuntu.com", d)
		}
	}
	return nil
}
