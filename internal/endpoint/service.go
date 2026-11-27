package endpoint

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// DeviceInfo is the NetShield inventory record an agent maps to.
type DeviceInfo struct {
	MAC   string `json:"mac"`
	IP    string `json:"ip"`
	Name  string `json:"name"`
	Group string `json:"group,omitempty"`
}

// Service is the adapter's core.
type Service struct {
	Cfg *Config
	DB  *DB
	// Device looks up an inventory record by MAC address.
	Device func(mac string) (*DeviceInfo, bool)
	Now    func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Outcome says what happened to an alert.
type Outcome string

// Possible outcomes of handling an alert.
const (
	Stored     Outcome = "stored"
	Duplicate  Outcome = "duplicate"
	Filtered   Outcome = "filtered"           // below the level or outside the groups
	Unapproved Outcome = "dropped-unapproved" // agent not approved by its owner: nothing is stored
	Identity   Outcome = "dropped-identity-changed"
	Revoked    Outcome = "dropped-revoked"
	Manager    Outcome = "ignored-manager"
	Before     Outcome = "dropped-before-approval" // a backfilled alert older than the owner's consent
)

// Handle applies the policy to one alert. Only approved agents' alerts that
// pass the level and group filters are stored; everything else is counted.
func (s *Service) Handle(a *Alert, source string) (Outcome, error) {
	now := s.now()
	if a.AgentID == "000" && s.Cfg.IgnoreManagerAlert {
		return Manager, s.DB.Count("ignored-manager")
	}
	isNew, err := s.DB.Seen(now, a.AgentID, a.AgentName, a.AgentIP)
	if err != nil {
		return "", err
	}
	if isNew {
		_ = s.DB.Audit(now, "system", "agent-pending", a.AgentID, map[string]string{"name": a.AgentName, "ip": a.AgentIP, "source": source})
	}
	ag, err := s.DB.Agent(a.AgentID)
	if err != nil {
		return "", err
	}
	switch {
	case !ag.RevokedAt.IsZero():
		return Revoked, s.DB.Count("dropped-revoked")
	case !ag.Approved():
		return Unapproved, s.DB.Count("dropped-unapproved")
	case ag.ApprovedName != a.AgentName:
		// An id reused by a differently named agent is a different machine.
		_ = s.DB.Audit(now, "system", "agent-identity-changed", a.AgentID, map[string]string{"approved_name": ag.ApprovedName, "name": a.AgentName})
		return Identity, s.DB.Count("dropped-identity-changed")
	}
	if source == "file" && a.Time.Before(ag.ApprovedAt) {
		// Consent applies from the moment it was given: reading an old alerts
		// file must not store what happened before then.
		return Before, s.DB.Count("dropped-before-approval")
	}
	if a.Level < s.Cfg.MinLevel || !a.hasGroup(s.Cfg.Groups) {
		return Filtered, s.DB.Count("filtered")
	}
	added, err := s.DB.AddEvent(a, now, source)
	if err != nil {
		return "", err
	}
	if !added {
		return Duplicate, nil
	}
	return Stored, s.DB.touchEvent(a.AgentID, a.Time)
}

// Approve records the owner's consent to monitor one agent and binds it to a
// device. The device must already be in the inventory, and the approval is tied
// to the agent's current name.
func (s *Service) Approve(agentID, mac, by, note string) error {
	if strings.TrimSpace(by) == "" || strings.TrimSpace(note) == "" {
		return errors.New("approval needs who approves (--by) and a note recording the device owner's consent (--note)")
	}
	if strings.ContainsAny(note, "\n\r\x00") || len(note) > 200 {
		return errors.New("note must be one line of at most 200 characters")
	}
	ag, err := s.DB.Agent(agentID)
	if err != nil {
		return fmt.Errorf("%w %q (an agent must have contacted the adapter or the manager API first)", err, agentID)
	}
	if ag.Name == "" {
		return errors.New("the agent has no name on record yet; run `endpoint sync` or wait for its first alert")
	}
	dev, ok := s.Device(mac)
	if !ok {
		return fmt.Errorf("no device with MAC %s in the NetShield inventory (run `devices scan`)", mac)
	}
	now := s.now()
	if err := s.DB.approve(agentID, ag.Name, dev.MAC, by, note, now); err != nil {
		return err
	}
	return s.DB.Audit(now, by, "agent-approved", agentID, map[string]string{"name": ag.Name, "device": dev.MAC, "device_ip": dev.IP, "note": note})
}

// Revoke withdraws approval. Stored events are kept; new ones are dropped.
func (s *Service) Revoke(agentID, by, reason string) error {
	if by == "" || strings.TrimSpace(reason) == "" {
		return errors.New("revoke needs who (--by) and a reason")
	}
	if _, err := s.DB.Agent(agentID); err != nil {
		return err
	}
	now := s.now()
	if err := s.DB.revoke(agentID, reason, now); err != nil {
		return err
	}
	return s.DB.Audit(now, by, "agent-revoked", agentID, map[string]string{"reason": reason})
}

// Health states of an agent.
const (
	HealthPending    = "pending-approval"
	HealthRevoked    = "revoked"
	HealthNever      = "never-connected"
	HealthDisconnect = "disconnected"
	HealthStale      = "stale"
	HealthActive     = "active"
	HealthUnknown    = "unknown"
)

// Health classifies an agent. An approved agent is stale when neither the
// manager's keepalive nor an event has been seen within the stale window.
func (s *Service) Health(a *Agent) string {
	switch {
	case !a.RevokedAt.IsZero():
		return HealthRevoked
	case !a.Approved():
		return HealthPending
	case a.APIStatus == "never_connected":
		return HealthNever
	case a.APIStatus == "disconnected":
		return HealthDisconnect
	}
	last := a.LastKeepAlive
	if a.LastEvent.After(last) {
		last = a.LastEvent
	}
	switch {
	case last.IsZero():
		return HealthUnknown
	case s.now().Sub(last) > time.Duration(s.Cfg.StaleAfterSeconds)*time.Second:
		return HealthStale
	}
	return HealthActive
}

// AgentView is an agent with its health and device.
type AgentView struct {
	Agent
	Health string      `json:"health"`
	Device *DeviceInfo `json:"device,omitempty"`
}

// Agents lists agents with health and the device each is mapped to.
func (s *Service) Agents() ([]AgentView, error) {
	list, err := s.DB.Agents()
	if err != nil {
		return nil, err
	}
	out := make([]AgentView, 0, len(list))
	for i := range list {
		v := AgentView{Agent: list[i], Health: s.Health(&list[i])}
		if list[i].DeviceMAC != "" {
			if d, ok := s.Device(list[i].DeviceMAC); ok {
				v.Device = d
			} else {
				v.Device = &DeviceInfo{MAC: list[i].DeviceMAC, Name: "(not in the inventory any more)"}
			}
		}
		out = append(out, v)
	}
	return out, nil
}

// EventView is an event joined to the device its agent is mapped to.
type EventView struct {
	Event
	AgentName string      `json:"agent_name"`
	Device    *DeviceInfo `json:"device,omitempty"`
}

// Events returns stored events with their device. A device filter (MAC or IP)
// keeps only events from agents mapped to it.
func (s *Service) Events(device, agentID string, limit int) ([]EventView, error) {
	agents, err := s.Agents()
	if err != nil {
		return nil, err
	}
	byID := map[string]AgentView{}
	for _, a := range agents {
		byID[a.ID] = a
	}
	evs, err := s.DB.Events(agentID, limit*4+100)
	if err != nil {
		return nil, err
	}
	var out []EventView
	for _, e := range evs {
		a := byID[e.AgentID]
		if device != "" && (a.Device == nil || (!strings.EqualFold(a.Device.MAC, device) && a.Device.IP != device)) {
			continue
		}
		out = append(out, EventView{Event: e, AgentName: a.Name, Device: a.Device})
		if len(out) == limit {
			break
		}
	}
	return out, nil
}

// IngestFile reads new lines of a Wazuh alerts.json (for example one the
// manager's host copies or mounts here). It remembers its position, waits for
// incomplete last lines, and restarts after truncation. Duplicates are
// harmless because alert ids are unique.
func (s *Service) IngestFile(ctx context.Context, path string) (stored, lines int, err error) {
	key := "off:" + path
	off, _ := strconv.ParseInt(s.DB.GetKV(key), 10, 64)
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, 0, err
	}
	if fi.Size() < off {
		off = 0
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return 0, 0, err
	}
	r := bufio.NewReaderSize(f, 64*1024)
	for ctx.Err() == nil {
		line, rerr := r.ReadBytes('\n')
		if rerr != nil { // end of file: a partial line waits for the next pass
			break
		}
		off += int64(len(line))
		lines++
		if int64(len(line)) > s.Cfg.MaxBodyBytes {
			_ = s.DB.Count("malformed")
			continue
		}
		a, perr := ParseAlert(line)
		if perr != nil {
			_ = s.DB.Count("malformed")
			continue
		}
		out, herr := s.Handle(a, "file")
		if herr != nil {
			return stored, lines, herr
		}
		if out == Stored {
			stored++
		}
	}
	if err := s.DB.SetKV(key, strconv.FormatInt(off, 10)); err != nil {
		return stored, lines, err
	}
	return stored, lines, ctx.Err()
}

// SyncAPI stores the manager API's view of the agents. New agents start
// unapproved. It is read-only.
func (s *Service) SyncAPI(ctx context.Context, api *ManagerAPI) (int, error) {
	list, err := api.Agents(ctx)
	if err != nil {
		return 0, err
	}
	now := s.now()
	for _, a := range list {
		if a.ID == "000" {
			continue
		}
		if _, err := netip.ParseAddr(a.IP); err != nil { // "any" and other markers mean no address
			a.IP = ""
		}
		isNew, err := s.DB.SetAPI(now, a)
		if err != nil {
			return 0, err
		}
		if isNew {
			_ = s.DB.Audit(now, "system", "agent-pending", a.ID, map[string]string{"name": a.Name, "ip": a.IP, "source": "api"})
		}
	}
	return len(list), nil
}
