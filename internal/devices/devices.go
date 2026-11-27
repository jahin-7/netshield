// Package devices keeps the device inventory: what was seen on the LAN
// (from DHCP leases and the neighbour table) plus names and groups the owner
// assigns. It stores metadata only.
package devices

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// Groups a device can belong to.
var Groups = []string{"family", "room", "student", "guest", "work", "iot", "unassigned"}

// Device is one inventory row.
type Device struct {
	MAC         string `json:"mac"`
	IP          string `json:"ip"`
	Hostname    string `json:"hostname"`
	DisplayName string `json:"display_name"`
	Group       string `json:"group"`
	Source      string `json:"source"`
	FirstSeen   int64  `json:"first_seen"` // unix seconds, UTC
	LastSeen    int64  `json:"last_seen"`
}

// Observation is one sighting of a device by a collector.
type Observation struct {
	MAC      string
	IP       string
	Hostname string
	Source   string
}

// Store is the SQLite-backed inventory.
type Store struct{ db *sql.DB }

// Open opens (creating if needed) the inventory database at path.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	const schema = `
CREATE TABLE IF NOT EXISTS devices (
	mac          TEXT PRIMARY KEY,
	ip           TEXT NOT NULL,
	hostname     TEXT NOT NULL DEFAULT '',
	display_name TEXT NOT NULL DEFAULT '',
	grp          TEXT NOT NULL DEFAULT 'unassigned',
	source       TEXT NOT NULL DEFAULT '',
	first_seen   INTEGER NOT NULL,
	last_seen    INTEGER NOT NULL
)`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close releases the database.
func (s *Store) Close() error { return s.db.Close() }

// NormalizeMAC lowercases and validates a MAC address.
func NormalizeMAC(s string) (string, error) {
	hw, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil || len(hw) != 6 {
		return "", fmt.Errorf("invalid MAC address %q", s)
	}
	return strings.ToLower(hw.String()), nil
}

// Observe records sightings, keeping any owner-assigned name and group.
func (s *Store) Observe(now time.Time, obs []Observation) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, o := range obs {
		mac, err := NormalizeMAC(o.MAC)
		if err != nil {
			return err
		}
		if _, err := netip.ParseAddr(o.IP); err != nil {
			return fmt.Errorf("invalid IP %q", o.IP)
		}
		_, err = tx.Exec(`
INSERT INTO devices (mac, ip, hostname, source, first_seen, last_seen)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(mac) DO UPDATE SET
	ip = excluded.ip,
	hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE devices.hostname END,
	source = excluded.source,
	last_seen = excluded.last_seen`,
			mac, o.IP, o.Hostname, o.Source, now.Unix(), now.Unix())
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SetName assigns the owner's display name for a device.
func (s *Store) SetName(mac, name string) error {
	mac, err := NormalizeMAC(mac)
	if err != nil {
		return err
	}
	name = strings.TrimSpace(name)
	if len(name) > 64 || strings.ContainsAny(name, "\n\r\x00") {
		return errors.New("name must be at most 64 characters with no control characters")
	}
	return s.update(`UPDATE devices SET display_name = ? WHERE mac = ?`, name, mac)
}

// SetGroup assigns a device to one of the known groups.
func (s *Store) SetGroup(mac, group string) error {
	mac, err := NormalizeMAC(mac)
	if err != nil {
		return err
	}
	valid := false
	for _, g := range Groups {
		valid = valid || g == group
	}
	if !valid {
		return fmt.Errorf("unknown group %q (valid: %s)", group, strings.Join(Groups, ", "))
	}
	return s.update(`UPDATE devices SET grp = ? WHERE mac = ?`, group, mac)
}

func (s *Store) update(q string, args ...any) error {
	res, err := s.db.Exec(q, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("no such device")
	}
	return nil
}

// List returns all devices ordered by IP.
func (s *Store) List() ([]Device, error) {
	rows, err := s.db.Query(`SELECT mac, ip, hostname, display_name, grp, source, first_seen, last_seen FROM devices`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.MAC, &d.IP, &d.Hostname, &d.DisplayName, &d.Group, &d.Source, &d.FirstSeen, &d.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	sortByIP(out)
	return out, rows.Err()
}

// Restore replaces the inventory with the given rows (used by backup restore).
func (s *Store) Restore(devs []Device) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM devices`); err != nil {
		return err
	}
	for _, d := range devs {
		mac, err := NormalizeMAC(d.MAC)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO devices (mac, ip, hostname, display_name, grp, source, first_seen, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			mac, d.IP, d.Hostname, d.DisplayName, d.Group, d.Source, d.FirstSeen, d.LastSeen); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func sortByIP(d []Device) {
	less := func(a, b string) bool {
		x, e1 := netip.ParseAddr(a)
		y, e2 := netip.ParseAddr(b)
		if e1 != nil || e2 != nil {
			return a < b
		}
		return x.Less(y)
	}
	for i := 1; i < len(d); i++ {
		for j := i; j > 0 && less(d[j].IP, d[j-1].IP); j-- {
			d[j], d[j-1] = d[j-1], d[j]
		}
	}
}

// ParseLeases reads dnsmasq's lease file: "expiry mac ip hostname clientid".
// Expired leases are skipped. A hostname of "*" means unknown.
func ParseLeases(r io.Reader, now time.Time) ([]Observation, error) {
	var out []Observation
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		exp, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil {
			continue
		}
		if exp != 0 && exp < now.Unix() { // 0 means infinite
			continue
		}
		mac, err := NormalizeMAC(f[1])
		if err != nil {
			continue
		}
		host := f[3]
		if host == "*" {
			host = ""
		}
		out = append(out, Observation{MAC: mac, IP: f[2], Hostname: host, Source: "dhcp"})
	}
	return out, sc.Err()
}

type neighJSON struct {
	Dst    string   `json:"dst"`
	Dev    string   `json:"dev"`
	LLAddr string   `json:"lladdr"`
	State  []string `json:"state"`
}

// ParseNeighbours reads `ip -j neigh show` output, keeping IPv4 entries on
// the given interface that have a resolved link-layer address.
func ParseNeighbours(data []byte, dev string) ([]Observation, error) {
	var rows []neighJSON
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, fmt.Errorf("parse neighbour table: %w", err)
	}
	var out []Observation
	for _, n := range rows {
		// `ip -j neigh show dev X` omits the dev field, so an empty one is accepted.
		if (n.Dev != "" && n.Dev != dev) || n.LLAddr == "" {
			continue
		}
		if a, err := netip.ParseAddr(n.Dst); err != nil || !a.Is4() {
			continue
		}
		bad := false
		for _, s := range n.State {
			if s == "FAILED" || s == "INCOMPLETE" {
				bad = true
			}
		}
		if bad {
			continue
		}
		mac, err := NormalizeMAC(n.LLAddr)
		if err != nil {
			continue
		}
		out = append(out, Observation{MAC: mac, IP: n.Dst, Source: "neighbour"})
	}
	return out, nil
}
