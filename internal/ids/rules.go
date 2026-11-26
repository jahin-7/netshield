package ids

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxRuleBytes = 128 << 20

// Fetcher opens a rule source.
type Fetcher func(ctx context.Context, s RuleSource) (io.ReadCloser, error)

// DefaultFetcher reads Path or fetches URL over https with a timeout.
func DefaultFetcher(ctx context.Context, s RuleSource) (io.ReadCloser, error) {
	if s.Path != "" {
		return os.Open(s.Path)
	}
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("http status %d", resp.StatusCode)
	}
	return &cancelCloser{resp.Body, cancel}, nil
}

type cancelCloser struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelCloser) Close() error { c.cancel(); return c.ReadCloser.Close() }

// RuleMeta records where a rule file came from and how it is doing.
type RuleMeta struct {
	Source      string    `json:"source"`
	LastAttempt time.Time `json:"last_attempt"`
	LastSuccess time.Time `json:"last_success"`
	Count       int       `json:"count"`
	NonAlert    int       `json:"non_alert"`
	SHA256      string    `json:"sha256"`
	LastError   string    `json:"last_error,omitempty"`
}

// CountRules counts rule lines and those whose action is not "alert". In
// passive IDS mode drop and reject rules only alert, but they are reported so
// nobody mistakes them for active protection.
func CountRules(data []byte) (total, nonAlert int) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		switch f[0] {
		case "alert":
			total++
		case "drop", "reject", "rejectsrc", "rejectdst", "rejectboth", "pass":
			total++
			nonAlert++
		}
	}
	return total, nonAlert
}

// RuleStore keeps the latest validated rule files under Dir/rules.
type RuleStore struct{ Dir string }

// RulePath returns where a source's validated rules are stored.
func (s RuleStore) RulePath(name string) string { return filepath.Join(s.Dir, "rules", name+".rules") }
func (s RuleStore) metaPath() string            { return filepath.Join(s.Dir, "rules.json") }

// LoadMeta returns the recorded metadata for every source.
func (s RuleStore) LoadMeta() (map[string]RuleMeta, error) {
	data, err := os.ReadFile(s.metaPath())
	if errors.Is(err, os.ErrNotExist) {
		return map[string]RuleMeta{}, nil
	}
	if err != nil {
		return nil, err
	}
	m := map[string]RuleMeta{}
	return m, json.Unmarshal(data, &m)
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s RuleStore) saveMeta(m map[string]RuleMeta) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(s.metaPath(), data, 0o600)
}

// Update refreshes one rule source. The new rules are validated by the
// engine (validate is given the candidate file) before they replace the old
// ones; any failure keeps the previous rules and records the error. A file
// that shrinks by more than half is rejected as suspect.
func (s RuleStore) Update(ctx context.Context, src RuleSource, fetch Fetcher, validate func(ctx context.Context, file string) error, now time.Time) error {
	meta, err := s.LoadMeta()
	if err != nil {
		return err
	}
	m := meta[src.Name]
	m.LastAttempt = now.UTC()
	if src.URL != "" {
		m.Source = src.URL
	} else {
		m.Source = "file:" + src.Path
	}
	fail := func(e error) error {
		m.LastError = e.Error()
		meta[src.Name] = m
		if err := s.saveMeta(meta); err != nil {
			return err
		}
		return e
	}
	rc, err := fetch(ctx, src)
	if err != nil {
		return fail(fmt.Errorf("fetch: %w", err))
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxRuleBytes+1))
	if err != nil {
		return fail(fmt.Errorf("read: %w", err))
	}
	if len(data) > maxRuleBytes {
		return fail(fmt.Errorf("rule file larger than %d MB", maxRuleBytes>>20))
	}
	total, nonAlert := CountRules(data)
	if total == 0 {
		return fail(errors.New("file contains no rules"))
	}
	if m.Count > 0 && total*2 < m.Count {
		return fail(fmt.Errorf("rule count fell from %d to %d; rejected as suspect", m.Count, total))
	}
	cand := s.RulePath(src.Name) + ".candidate"
	if err := writeAtomic(cand, data, 0o600); err != nil {
		return fail(err)
	}
	defer os.Remove(cand)
	if err := validate(ctx, cand); err != nil {
		return fail(fmt.Errorf("engine rejected the rules: %w", err))
	}
	if err := os.Rename(cand, s.RulePath(src.Name)); err != nil {
		return fail(err)
	}
	sum := sha256.Sum256(data)
	m.Count, m.NonAlert, m.SHA256, m.LastSuccess, m.LastError = total, nonAlert, hex.EncodeToString(sum[:]), now.UTC(), ""
	meta[src.Name] = m
	return s.saveMeta(meta)
}

// RuleStatus is the freshness of one rule source.
type RuleStatus struct {
	Name   string `json:"name"`
	State  string `json:"state"` // fresh, stale, missing or error
	Count  int    `json:"count"`
	Detail string `json:"detail,omitempty"`
}

// Status reports the state of every configured source.
func (s RuleStore) Status(c *Config, now time.Time) ([]RuleStatus, error) {
	meta, err := s.LoadMeta()
	if err != nil {
		return nil, err
	}
	var out []RuleStatus
	for _, src := range c.RuleSources {
		m, ok := meta[src.Name]
		st := RuleStatus{Name: src.Name, Count: m.Count}
		switch {
		case !ok || m.LastSuccess.IsZero():
			st.State, st.Detail = "missing", "never updated successfully"
			if m.LastError != "" {
				st.State, st.Detail = "error", m.LastError
			}
		default:
			age := now.Sub(m.LastSuccess)
			switch {
			case age > src.MaxAgeOf():
				st.State, st.Detail = "stale", fmt.Sprintf("last success %s ago, max age %s", age.Round(time.Minute), src.MaxAge)
			case m.LastError != "" && m.LastAttempt.After(m.LastSuccess):
				st.State, st.Detail = "error", "latest update failed, using older rules: "+m.LastError
			default:
				st.State = "fresh"
			}
			if m.NonAlert > 0 {
				st.Detail = strings.TrimSpace(st.Detail + fmt.Sprintf(" (%d drop/reject/pass rules only alert in passive mode)", m.NonAlert))
			}
		}
		out = append(out, st)
	}
	return out, nil
}
