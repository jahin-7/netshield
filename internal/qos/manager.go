package qos

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/jahin-7/netshield/internal/execx"
)

// Manager applies and rolls back the QoS configuration.
type Manager struct {
	Run      execx.Runner
	StateDir string
	LAN      string
}

// State is what Apply saved so Rollback can undo it.
type State struct {
	IFB        string    `json:"ifb"`
	CreatedIFB bool      `json:"created_ifb"`
	Mode       string    `json:"mode"`
	AppliedAt  time.Time `json:"applied_at"`
}

// ErrNoState means no QoS configuration is applied.
var ErrNoState = errors.New("no applied qos state to roll back")

func (m *Manager) statePath() string { return filepath.Join(m.StateDir, "qos-state.json") }

// Apply creates the IFB device if needed and loads the scheduling tree. Any
// failure removes everything NetShield added.
func (m *Manager) Apply(ctx context.Context, q *Config) error {
	if err := os.MkdirAll(m.StateDir, 0o700); err != nil {
		return err
	}
	_, showErr := m.Run.Run(ctx, "", "ip", "link", "show", q.IFB)
	ifbMissing := showErr != nil
	st, err := m.loadState()
	if errors.Is(err, ErrNoState) {
		// Remember whether the IFB device is ours so rollback only deletes
		// what Apply created.
		st = &State{IFB: q.IFB, CreatedIFB: ifbMissing}
	} else if err != nil {
		return err
	}
	st.Mode, st.AppliedAt = q.Mode, time.Now().UTC()
	if err := m.saveState(st); err != nil {
		return err
	}
	if ifbMissing {
		if _, err := m.Run.Run(ctx, "", "ip", "link", "add", q.IFB, "type", "ifb"); err != nil {
			_ = m.Rollback(ctx)
			return fmt.Errorf("create ifb: %w", err)
		}
	}
	for _, c := range Plan(q, m.LAN) {
		if _, err := m.Run.Run(ctx, "", c.Args[0], c.Args[1:]...); err != nil && !c.IgnoreErr {
			_ = m.Rollback(ctx)
			return fmt.Errorf("%s: %w", c.String(), err)
		}
	}
	return nil
}

// Rollback removes NetShield's qdiscs (restoring the interface defaults) and
// deletes the IFB device if Apply created it.
func (m *Manager) Rollback(ctx context.Context) error {
	st, err := m.loadState()
	if err != nil {
		return err
	}
	for _, c := range clearCmds(m.LAN, st.IFB) {
		_, _ = m.Run.Run(ctx, "", c.Args[0], c.Args[1:]...)
	}
	if st.CreatedIFB {
		if _, err := m.Run.Run(ctx, "", "ip", "link", "del", st.IFB); err != nil {
			return fmt.Errorf("delete ifb: %w", err)
		}
	}
	return os.Remove(m.statePath())
}

// Qdisc is one qdisc as reported by `tc -s -j qdisc show`.
type Qdisc struct {
	Kind       string `json:"kind"`
	Handle     string `json:"handle"`
	Parent     string `json:"parent"`
	Root       bool   `json:"root"`
	Bytes      int64  `json:"bytes"`
	Packets    int64  `json:"packets"`
	Drops      int64  `json:"drops"`
	Overlimits int64  `json:"overlimits"`
	Requeues   int64  `json:"requeues"`
	Backlog    int64  `json:"backlog"`
}

// Qdiscs returns the qdiscs on a device with their counters.
func (m *Manager) Qdiscs(ctx context.Context, dev string) ([]Qdisc, error) {
	out, err := m.Run.Run(ctx, "", "tc", "-s", "-j", "qdisc", "show", "dev", dev)
	if err != nil {
		return nil, err
	}
	return ParseQdiscs([]byte(out))
}

// ParseQdiscs decodes `tc -s -j qdisc show` output.
func ParseQdiscs(data []byte) ([]Qdisc, error) {
	var q []Qdisc
	if err := json.Unmarshal(data, &q); err != nil {
		return nil, fmt.Errorf("parse tc output: %w", err)
	}
	return q, nil
}

// Stats is a counter snapshot for both shaped directions.
type Stats struct {
	Time     time.Time `json:"time"`
	Mode     string    `json:"mode"`
	Upload   []Qdisc   `json:"upload"`   // on the IFB device
	Download []Qdisc   `json:"download"` // on the LAN egress
}

// Stats collects counters for the applied configuration.
func (m *Manager) Stats(ctx context.Context) (*Stats, error) {
	st, err := m.loadState()
	if err != nil {
		return nil, err
	}
	up, err := m.Qdiscs(ctx, st.IFB)
	if err != nil {
		return nil, err
	}
	down, err := m.Qdiscs(ctx, m.LAN)
	if err != nil {
		return nil, err
	}
	return &Stats{Time: time.Now().UTC(), Mode: st.Mode, Upload: up, Download: down}, nil
}

// Verify checks that the live qdiscs match the applied mode.
func (m *Manager) Verify(ctx context.Context) error {
	st, err := m.loadState()
	if err != nil {
		return err
	}
	want := "htb"
	if st.Mode == ModeCake {
		// A pure CAKE tree is used unless per-device caps force an HTB wrapper.
		want = ""
	}
	for _, dev := range []string{st.IFB, m.LAN} {
		qs, err := m.Qdiscs(ctx, dev)
		if err != nil {
			return err
		}
		var root string
		for _, q := range qs {
			if q.Root {
				root = q.Kind
			}
		}
		if root == "" || (want != "" && root != want) || (want == "" && root != "cake" && root != "htb") {
			return fmt.Errorf("%s: unexpected root qdisc %q for mode %s", dev, root, st.Mode)
		}
	}
	qs, err := m.Qdiscs(ctx, m.LAN)
	if err != nil {
		return err
	}
	for _, q := range qs {
		if q.Kind == "ingress" {
			return nil
		}
	}
	return errors.New("lan ingress redirect is missing")
}

func (m *Manager) loadState() (*State, error) {
	data, err := os.ReadFile(m.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoState
	}
	if err != nil {
		return nil, err
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("corrupt qos state: %w", err)
	}
	return &st, nil
}

func (m *Manager) saveState(st *State) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.statePath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.statePath())
}
