package report

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// MaxStored bounds the archive; the oldest reports are removed beyond it.
const MaxStored = 1000

var idPattern = regexp.MustCompile(`^[a-z0-9-]{1,80}$`)

// ErrNotFound is returned for an unknown report ID.
var ErrNotFound = errors.New("no such report")

// Store keeps finished reports as JSON files. Every export is rendered from
// the stored report, so a download always matches what was generated.
type Store struct{ Dir string }

// Summary is one line of the report list.
type Summary struct {
	ID          string    `json:"id"`
	Kind        Kind      `json:"kind"`
	Title       string    `json:"title"`
	Subject     string    `json:"subject,omitempty"`
	GeneratedAt time.Time `json:"generated_at"`
	From        time.Time `json:"from"`
	To          time.Time `json:"to"`
	Scheduled   bool      `json:"scheduled"`
	Warnings    int       `json:"warnings"`
}

func summarize(id string, r *Report) Summary {
	return Summary{ID: id, Kind: r.Kind, Title: r.Title, Subject: r.Subject, GeneratedAt: r.GeneratedAt, From: r.From, To: r.To,
		Scheduled: len(id) > 0 && id[0] == 's', Warnings: len(r.Warnings)}
}

// ScheduledID names a scheduled report after its template and window start,
// so building the same period twice is recognised and skipped.
func ScheduledID(k Kind, from time.Time) string { return fmt.Sprintf("s-%s-%d", k, from.Unix()) }

// NewID names an on-demand report.
func NewID(k Kind, now time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("m-%s-%d-%s", k, now.Unix(), hex.EncodeToString(b[:]))
}

func (s *Store) path(id string) (string, error) {
	if !idPattern.MatchString(id) {
		return "", ErrNotFound
	}
	return filepath.Join(s.Dir, id+".json"), nil
}

// Has reports whether a report exists.
func (s *Store) Has(id string) bool {
	p, err := s.path(id)
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

// Save writes a report atomically with owner-only permissions. It refuses to
// replace an existing report.
func (s *Store) Save(id string, r *Report) error {
	p, err := s.path(id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	s.sweepTemp(time.Now())
	tmp, err := os.CreateTemp(s.Dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), p); err != nil { // fails if it exists
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("report %s already exists", id)
		}
		return err
	}
	return s.prune()
}

// Get loads one report.
func (s *Store) Get(id string) (*Report, error) {
	p, err := s.path(id)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("report %s is damaged: %w", id, err)
	}
	return &r, nil
}

// List returns summaries, newest first. A damaged file is skipped and counted.
func (s *Store) List() (out []Summary, damaged int, err error) {
	ents, err := os.ReadDir(s.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return []Summary{}, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	out = []Summary{}
	for _, e := range ents {
		n := e.Name()
		if filepath.Ext(n) != ".json" {
			continue
		}
		id := n[:len(n)-5]
		r, err := s.Get(id)
		if err != nil {
			damaged++
			continue
		}
		out = append(out, summarize(id, r))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GeneratedAt.After(out[j].GeneratedAt) })
	return out, damaged, nil
}

func (s *Store) prune() error {
	l, _, err := s.List()
	if err != nil || len(l) <= MaxStored {
		return err
	}
	for _, x := range l[MaxStored:] {
		if p, err := s.path(x.ID); err == nil {
			os.Remove(p)
		}
	}
	return nil
}

// staleTemp is how old a leftover temporary file must be before it is removed.
// A process killed between creating its temporary file and renaming it leaves
// one behind; nothing reads it, but it must not pile up on a full disk.
const staleTemp = 10 * time.Minute

func (s *Store) sweepTemp(now time.Time) {
	ents, err := os.ReadDir(s.Dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), ".tmp-") {
			continue
		}
		if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > staleTemp {
			os.Remove(filepath.Join(s.Dir, e.Name()))
		}
	}
}
