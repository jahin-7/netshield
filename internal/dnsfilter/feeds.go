package dnsfilter

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	maxFeedBytes   = 64 << 20
	maxFeedEntries = 2_000_000
)

var label = func(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// NormalizeDomain lowercases a name, strips a trailing dot, and rejects
// anything that is not a plausible DNS name (IP addresses, single labels,
// "localhost", bad characters).
func NormalizeDomain(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if s == "" || len(s) > 253 || s == "localhost" {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return "", false
	}
	for _, p := range parts {
		if !label(p) {
			return "", false
		}
	}
	return s, true
}

// ParseFeed extracts domains from a feed in "hosts" or "domains" format.
// Invalid lines are skipped and counted.
func ParseFeed(r io.Reader, format string) (domains []string, skipped int, err error) {
	seen := map[string]bool{}
	sc := bufio.NewScanner(io.LimitReader(r, maxFeedBytes))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		var cands []string
		switch format {
		case "hosts":
			if len(f) < 2 {
				skipped++
				continue
			}
			if _, err := netip.ParseAddr(f[0]); err != nil {
				skipped++
				continue
			}
			cands = f[1:]
		case "domains":
			cands = f[:1]
		default:
			return nil, 0, fmt.Errorf("unknown feed format %q", format)
		}
		for _, c := range cands {
			d, ok := NormalizeDomain(c)
			if !ok {
				skipped++
				continue
			}
			if !seen[d] {
				seen[d] = true
				domains = append(domains, d)
				if len(domains) > maxFeedEntries {
					return nil, skipped, fmt.Errorf("feed has more than %d entries", maxFeedEntries)
				}
			}
		}
	}
	sort.Strings(domains)
	return domains, skipped, sc.Err()
}

// FeedMeta records where a feed's data came from and how it is doing.
type FeedMeta struct {
	Source      string    `json:"source"`
	Category    string    `json:"category"`
	Confidence  float64   `json:"confidence"`
	LastAttempt time.Time `json:"last_attempt"`
	LastSuccess time.Time `json:"last_success"`
	Count       int       `json:"count"`
	SHA256      string    `json:"sha256"`
	LastError   string    `json:"last_error,omitempty"`
}

// Fetcher opens a feed's source. The default reads local files and fetches
// https URLs with a timeout.
type Fetcher func(ctx context.Context, f Feed) (io.ReadCloser, error)

// DefaultFetcher reads Path or fetches URL over https.
func DefaultFetcher(ctx context.Context, f Feed) (io.ReadCloser, error) {
	if f.Path != "" {
		return os.Open(f.Path)
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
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

// Store keeps feed data and metadata under Dir.
type Store struct{ Dir string }

func (s Store) listPath(name string) string { return filepath.Join(s.Dir, "feeds", name+".list") }
func (s Store) metaPath() string            { return filepath.Join(s.Dir, "feeds.json") }

// LoadMeta returns the recorded metadata for every feed.
func (s Store) LoadMeta() (map[string]FeedMeta, error) {
	data, err := os.ReadFile(s.metaPath())
	if errors.Is(err, os.ErrNotExist) {
		return map[string]FeedMeta{}, nil
	}
	if err != nil {
		return nil, err
	}
	m := map[string]FeedMeta{}
	return m, json.Unmarshal(data, &m)
}

func (s Store) saveMeta(m map[string]FeedMeta) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(s.metaPath(), data, 0o600)
}

// Domains returns a feed's stored domains.
func (s Store) Domains(name string) ([]string, error) {
	data, err := os.ReadFile(s.listPath(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return strings.Fields(string(data)), nil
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

// Update refreshes one feed. On any failure the previous data is kept and the
// error is recorded, so a bad update can never empty a blocklist. A feed that
// shrinks by more than half is treated as suspect and rejected.
func (s Store) Update(ctx context.Context, f Feed, fetch Fetcher, now time.Time) error {
	meta, err := s.LoadMeta()
	if err != nil {
		return err
	}
	m := meta[f.Name]
	m.Source, m.Category, m.Confidence, m.LastAttempt = sourceOf(f), f.Category, f.Confidence, now.UTC()
	fail := func(e error) error {
		m.LastError = e.Error()
		meta[f.Name] = m
		if err := s.saveMeta(meta); err != nil {
			return err
		}
		return e
	}
	rc, err := fetch(ctx, f)
	if err != nil {
		return fail(fmt.Errorf("fetch: %w", err))
	}
	defer rc.Close()
	h := sha256.New()
	domains, skipped, err := ParseFeed(io.TeeReader(rc, h), f.Format)
	if err != nil {
		return fail(fmt.Errorf("parse: %w", err))
	}
	if len(domains) == 0 {
		return fail(errors.New("feed contained no valid domains"))
	}
	if m.Count > 0 && len(domains)*2 < m.Count {
		return fail(fmt.Errorf("feed shrank from %d to %d entries; rejected as suspect", m.Count, len(domains)))
	}
	if err := writeAtomic(s.listPath(f.Name), []byte(strings.Join(domains, "\n")+"\n"), 0o600); err != nil {
		return fail(err)
	}
	m.Count, m.SHA256, m.LastSuccess, m.LastError = len(domains), hex.EncodeToString(h.Sum(nil)), now.UTC(), ""
	if skipped > 0 {
		m.LastError = fmt.Sprintf("updated; %d invalid lines skipped", skipped)
	}
	meta[f.Name] = m
	return s.saveMeta(meta)
}

func sourceOf(f Feed) string {
	if f.URL != "" {
		return f.URL
	}
	return "file:" + f.Path
}

// FeedStatus is the freshness of one feed.
type FeedStatus struct {
	Name     string
	State    string // fresh, stale, missing or error
	Age      time.Duration
	Count    int
	Category string
	Detail   string
}

// Status reports the state of every configured feed.
func (s Store) Status(c *Config, now time.Time) ([]FeedStatus, error) {
	meta, err := s.LoadMeta()
	if err != nil {
		return nil, err
	}
	var out []FeedStatus
	for _, f := range c.Feeds {
		m, ok := meta[f.Name]
		st := FeedStatus{Name: f.Name, Category: f.Category, Count: m.Count}
		switch {
		case !ok || m.LastSuccess.IsZero():
			st.State, st.Detail = "missing", "never updated successfully"
			if m.LastError != "" {
				st.State, st.Detail = "error", m.LastError
			}
		default:
			st.Age = now.Sub(m.LastSuccess)
			switch {
			case st.Age > f.MaxAgeOf():
				st.State = "stale"
				st.Detail = fmt.Sprintf("last success %s ago, max age %s", st.Age.Round(time.Minute), f.MaxAge)
			case m.LastError != "" && m.LastAttempt.After(m.LastSuccess):
				st.State, st.Detail = "error", "latest update failed, using older data: "+m.LastError
			default:
				st.State = "fresh"
			}
		}
		out = append(out, st)
	}
	return out, nil
}
