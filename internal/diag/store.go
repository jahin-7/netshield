package diag

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	snapshotPrefix = "snapshot-"
	maxSnapshots   = 500
)

func diagDir(stateDir string) string { return filepath.Join(stateDir, "diag") }

// Save stores a snapshot with owner-only permissions and prunes old ones.
func Save(stateDir string, s *Snapshot) (string, error) {
	dir := diagDir(stateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return "", err
	}
	name := snapshotPrefix + s.Time.UTC().Format("20060102T150405.000Z") + ".json"
	path := filepath.Join(dir, name)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	return path, prune(dir, maxSnapshots)
}

func listSnapshots(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), snapshotPrefix) && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

func prune(dir string, keep int) error {
	names, err := listSnapshots(dir)
	if err != nil {
		return err
	}
	for len(names) > keep {
		if err := os.Remove(filepath.Join(dir, names[0])); err != nil {
			return err
		}
		names = names[1:]
	}
	return nil
}

// Recent returns up to n snapshots, newest first.
func Recent(stateDir string, n int) ([]*Snapshot, error) {
	dir := diagDir(stateDir)
	names, err := listSnapshots(dir)
	if err != nil {
		return nil, err
	}
	var out []*Snapshot
	for i := len(names) - 1; i >= 0 && len(out) < n; i-- {
		data, err := os.ReadFile(filepath.Join(dir, names[i]))
		if err != nil {
			return nil, err
		}
		var s Snapshot
		if err := json.Unmarshal(data, &s); err != nil {
			return nil, fmt.Errorf("%s: %w", names[i], err)
		}
		out = append(out, &s)
	}
	return out, nil
}

// Persisted counts, for each diagnosis ID, how many of the most recent
// snapshots in a row (newest first) contained it.
func Persisted(recent []*Snapshot) map[string]int {
	out := map[string]int{}
	if len(recent) == 0 {
		return out
	}
	for _, d := range recent[0].Diagnoses {
		n := 0
		for _, s := range recent {
			found := false
			for _, x := range s.Diagnoses {
				found = found || x.ID == d.ID
			}
			if !found {
				break
			}
			n++
		}
		out[d.ID] = n
	}
	return out
}

// Report renders a snapshot as a plain-language Markdown report.
func Report(s *Snapshot, loc *time.Location) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Network diagnostics report\n\nGenerated for the measurement taken at %s (%s; stored as %s UTC).\n\n",
		s.Time.In(loc).Format("2006-01-02 15:04:05"), loc, s.Time.UTC().Format("15:04:05"))
	b.WriteString("A diagnosis states what the measurements support. It is not proof of who is at fault, and one run cannot prove an ISP problem.\n\n## Findings\n\n")
	for _, d := range s.Diagnoses {
		fmt.Fprintf(&b, "### %s\n\n- **Confidence:** %s\n- **Code:** %s\n", d.Title, d.Confidence, d.ID)
		if len(d.Affected) > 0 {
			fmt.Fprintf(&b, "- **Affected:** %s\n", strings.Join(d.Affected, ", "))
		}
		b.WriteString("- **Evidence:**\n")
		for _, e := range d.Evidence {
			fmt.Fprintf(&b, "  - %s\n", e)
		}
		fmt.Fprintf(&b, "- **Next step:** %s\n\n", d.NextTest)
	}
	b.WriteString("## Measurements\n\n| class | name | target | result |\n|---|---|---|---|\n")
	for _, p := range s.Probes {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", p.Class, p.Name, p.Target, describe(p))
	}
	fmt.Fprintf(&b, "\nNetShield host: CPU %.0f%% busy, load %.2f, %d MB memory available.\n", s.Host.CPUBusyPct, s.Host.Load1, s.Host.MemAvailMB)
	if s.Bloat != nil {
		fmt.Fprintf(&b, "\nLatency under load (%s): idle avg %.0f ms, loaded avg %.0f ms (p95 %.0f ms); up %.1f Mbit/s, down %.1f Mbit/s; scheduler %s.\n",
			s.Bloat.Time.In(loc).Format("2006-01-02 15:04"), s.Bloat.UnloadedAvgMS, s.Bloat.LoadedAvgMS, s.Bloat.LoadedP95MS, s.Bloat.UpMbit, s.Bloat.DownMbit, orNone(s.Bloat.Scheduler))
	}
	if len(s.Links) > 0 {
		b.WriteString("\n## Links\n\n")
		for _, l := range s.Links {
			fmt.Fprintf(&b, "- %s (%s): %s\n", l.Iface, l.Kind, l.Detail)
		}
	}
	if len(s.Unavailable) > 0 {
		b.WriteString("\n## Not measured\n\nThese values were not available and were not guessed:\n\n")
		for _, u := range s.Unavailable {
			fmt.Fprintf(&b, "- %s: %s\n", u.Item, u.Reason)
		}
	}
	return b.String()
}
