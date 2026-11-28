package api

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/jahin-7/netshield/internal/config"
	"github.com/jahin-7/netshield/internal/corr"
	"github.com/jahin-7/netshield/internal/devices"
	"github.com/jahin-7/netshield/internal/diag"
	"github.com/jahin-7/netshield/internal/dnsfilter"
	"github.com/jahin-7/netshield/internal/endpoint"
	"github.com/jahin-7/netshield/internal/execx"
	"github.com/jahin-7/netshield/internal/ids"
	"github.com/jahin-7/netshield/internal/qos"
	"github.com/jahin-7/netshield/internal/response"
	"github.com/jahin-7/netshield/internal/scan"
)

// Backend is the only thing the dashboard talks to. It reads the same stores
// the command-line tool writes and performs changes through the same service
// packages, so every dashboard action takes the validated path that the CLI
// takes. It never runs a shell and never touches nftables itself.
type Backend struct {
	StateDir string
	Gateway  string // gateway configuration file

	NotifyPath, BackupPath, QoSPath, DiagPath, DNSPath, IDSPath, CorrPath, RespPath, ScanPath, EndpointPath string

	Suricata, Unbound, UnboundCheck string

	// DiskFree reports available and total bytes; tests replace it.
	DiskFree func(path string) (avail, total uint64, err error)

	Tailscale string // tailscale executable; empty means "tailscale"

	ReportTZ string // display timezone for reports; empty means Asia/Dhaka

	Run execx.Runner
	Now func() time.Time
}

func (b *Backend) now() time.Time {
	if b.Now != nil {
		return b.Now().UTC()
	}
	return time.Now().UTC()
}

func (b *Backend) path(parts ...string) string {
	return filepath.Join(append([]string{b.StateDir}, parts...)...)
}

func has(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// ErrNotConfigured is returned when a subsystem has no configuration file.
var ErrNotConfigured = errors.New("not configured")

func (b *Backend) gateway() (*config.Config, error) {
	if b.Gateway == "" {
		return nil, ErrNotConfigured
	}
	c, err := config.Load(b.Gateway)
	if err != nil {
		return nil, err
	}
	return c, c.Validate(config.LabPolicy())
}

func osUser() string {
	if u, err := user.Current(); err == nil {
		return fmt.Sprintf("%s(%s)", u.Username, u.Uid)
	}
	return ""
}

// ---- devices ----

func (b *Backend) deviceStore() (*devices.Store, error) {
	if err := os.MkdirAll(b.StateDir, 0o700); err != nil {
		return nil, err
	}
	return devices.Open(b.path("netshield.db"))
}

// Devices lists the inventory.
func (b *Backend) Devices() ([]devices.Device, error) {
	if !has(b.path("netshield.db")) {
		return []devices.Device{}, nil
	}
	s, err := b.deviceStore()
	if err != nil {
		return nil, err
	}
	defer s.Close()
	l, err := s.List()
	if l == nil {
		l = []devices.Device{}
	}
	return l, err
}

// SetDeviceName renames a device.
func (b *Backend) SetDeviceName(mac, name string) error {
	mac, err := devices.NormalizeMAC(mac)
	if err != nil {
		return err
	}
	s, err := b.deviceStore()
	if err != nil {
		return err
	}
	defer s.Close()
	return s.SetName(mac, name)
}

// SetDeviceGroup moves a device to a group.
func (b *Backend) SetDeviceGroup(mac, group string) error {
	mac, err := devices.NormalizeMAC(mac)
	if err != nil {
		return err
	}
	s, err := b.deviceStore()
	if err != nil {
		return err
	}
	defer s.Close()
	return s.SetGroup(mac, group)
}

func (b *Backend) deviceInfo(mac string) (*endpoint.DeviceInfo, bool) {
	mac, err := devices.NormalizeMAC(mac)
	if err != nil {
		return nil, false
	}
	list, err := b.Devices()
	if err != nil {
		return nil, false
	}
	for _, d := range list {
		if d.MAC == mac {
			name := d.DisplayName
			if name == "" {
				name = d.Hostname
			}
			return &endpoint.DeviceInfo{MAC: d.MAC, IP: d.IP, Name: name, Group: d.Group}, true
		}
	}
	return nil, false
}

// ---- security ----

func (b *Backend) idsDB() (*ids.DB, error) {
	p := b.path("ids", "ids.db")
	if !has(p) {
		return nil, nil
	}
	return ids.OpenDB(p)
}

// AlertQuery filters the alert list.
type AlertQuery struct {
	Device     string
	Level      string
	Suppressed bool
	Limit      int
}

// Alerts returns IDS alerts, newest first.
func (b *Backend) Alerts(q AlertQuery) ([]ids.StoredEvent, error) {
	db, err := b.idsDB()
	if err != nil || db == nil {
		return []ids.StoredEvent{}, err
	}
	defer db.Close()
	l, err := db.ListEvents(ids.EventFilter{DeviceIP: q.Device, Level: q.Level, IncludeSuppressed: q.Suppressed, Limit: q.Limit})
	if l == nil {
		l = []ids.StoredEvent{}
	}
	return l, err
}

// Findings returns correlated findings, highest score first.
func (b *Backend) Findings(deviceIP, level string, limit int) ([]corr.Finding, error) {
	p := b.path("corr", "corr.db")
	if !has(p) {
		return []corr.Finding{}, nil
	}
	db, err := corr.OpenDB(p)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	l, err := db.ListFindings(corr.FindingFilter{DeviceIP: deviceIP, Level: level, Limit: limit})
	if l == nil {
		l = []corr.Finding{}
	}
	return l, err
}

// Finding returns one finding with its reasons and evidence.
func (b *Backend) Finding(alertID int64) (*corr.Finding, error) {
	p := b.path("corr", "corr.db")
	if !has(p) {
		return nil, nil
	}
	db, err := corr.OpenDB(p)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	l, err := db.ListFindings(corr.FindingFilter{AlertID: alertID})
	if err != nil || len(l) == 0 {
		return nil, err
	}
	return &l[0], nil
}

// IDSStatus reports the sensor and its rule sources.
func (b *Backend) IDSStatus(ctx context.Context) (*ids.Status, error) {
	gw, err := b.gateway()
	if err != nil {
		return nil, err
	}
	cfg, err := ids.LoadConfig(b.IDSPath)
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(gw); err != nil {
		return nil, err
	}
	lan, _ := gw.LAN().Prefix()
	db, err := b.idsDB()
	if err != nil {
		return nil, err
	}
	if db == nil {
		return nil, ErrNotConfigured
	}
	defer db.Close()
	m := &ids.Manager{Run: b.Run, Dir: b.path("ids"), Binary: b.Suricata, LAN: lan}
	return m.Status(ctx, cfg, db, b.now())
}

// ---- DNS ----

// DNSView is the DNS protection screen.
type DNSView struct {
	Running      bool                      `json:"running"`
	Healthy      bool                      `json:"healthy"`
	Version      int                       `json:"config_version"`
	Error        string                    `json:"error,omitempty"`
	StaleFeeds   int                       `json:"stale_feeds"`
	Feeds        []DNSFeed                 `json:"feeds"`
	Rules        []dnsfilter.Rule          `json:"rules"`
	FalsePos     []dnsfilter.FalsePositive `json:"false_positives"`
	QueriesTotal int                       `json:"recent_queries"`
	Blocked      int                       `json:"recent_blocked"`
}

// DNSFeed is one blocklist feed.
type DNSFeed struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	State    string `json:"state"`
	AgeSec   int64  `json:"age_seconds"`
	Count    int    `json:"count"`
	Detail   string `json:"detail,omitempty"`
}

func (b *Backend) dnsDB() (*dnsfilter.DB, error) {
	p := b.path("dns", "dns.db")
	if !has(p) {
		return nil, nil
	}
	return dnsfilter.OpenDB(p)
}

// DNS reports resolver health, feeds, rules and false-positive reports.
func (b *Backend) DNS(ctx context.Context) (*DNSView, error) {
	gw, err := b.gateway()
	if err != nil {
		return nil, err
	}
	cfg, err := dnsfilter.LoadConfig(b.DNSPath)
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(gw); err != nil {
		return nil, err
	}
	lan, _ := gw.LAN().Prefix()
	now := b.now()
	m := &dnsfilter.Manager{Run: b.Run, Dir: b.path("dns"), Binary: b.Unbound, Checkconf: b.UnboundCheck, LAN: lan}
	st, err := m.Status(ctx, cfg, now)
	if err != nil {
		return nil, err
	}
	v := &DNSView{Running: st.Running, Healthy: st.Healthy, Version: st.Version, Error: st.Error, StaleFeeds: st.Stale,
		Feeds: []DNSFeed{}, Rules: []dnsfilter.Rule{}, FalsePos: []dnsfilter.FalsePositive{}}
	for _, f := range st.Feeds {
		v.Feeds = append(v.Feeds, DNSFeed{Name: f.Name, Category: f.Category, State: f.State, AgeSec: int64(f.Age.Seconds()), Count: f.Count, Detail: f.Detail})
	}
	db, err := b.dnsDB()
	if err != nil || db == nil {
		return v, err
	}
	defer db.Close()
	if r, err := db.ActiveRules(now); err == nil && r != nil {
		v.Rules = r
	}
	if fp, err := db.ListFalsePositives(); err == nil && fp != nil {
		v.FalsePos = fp
	}
	if qs, err := db.ListQueries("", "", 1000); err == nil {
		v.QueriesTotal = len(qs)
		for _, q := range qs {
			if q.Decision != "allow" && q.Decision != "allowed" {
				v.Blocked++
			}
		}
	}
	return v, nil
}

// DNSQueries lists recent queries.
func (b *Backend) DNSQueries(clientIP, decision string, limit int) ([]dnsfilter.QueryRecord, error) {
	db, err := b.dnsDB()
	if err != nil || db == nil {
		return []dnsfilter.QueryRecord{}, err
	}
	defer db.Close()
	l, err := db.ListQueries(clientIP, decision, limit)
	if l == nil {
		l = []dnsfilter.QueryRecord{}
	}
	return l, err
}

// ---- bandwidth ----

// BandwidthView is the bandwidth screen.
type BandwidthView struct {
	Mode          string            `json:"mode,omitempty"`
	UploadKbit    int               `json:"upload_kbit,omitempty"`
	DownloadKbit  int               `json:"download_kbit,omitempty"`
	GroupPriority map[string]string `json:"group_priority,omitempty"`
	Limits        []qos.Device      `json:"device_limits"`
	Stats         *qos.Stats        `json:"stats,omitempty"`
	StatsError    string            `json:"stats_error,omitempty"`
	History       []BandwidthPoint  `json:"history"`
}

// BandwidthPoint is one stored diagnostics snapshot.
type BandwidthPoint struct {
	Time      time.Time        `json:"time"`
	Probes    []diag.Probe     `json:"probes"`
	Diagnoses []diag.Diagnosis `json:"diagnoses"`
}

// Bandwidth reports the scheduler setup, live counters and recent measurements.
func (b *Backend) Bandwidth(ctx context.Context) (*BandwidthView, error) {
	v := &BandwidthView{Limits: []qos.Device{}, History: []BandwidthPoint{}}
	if b.QoSPath != "" {
		gw, err := b.gateway()
		if err != nil {
			return nil, err
		}
		f, err := os.ReadFile(b.QoSPath)
		if err != nil {
			return nil, err
		}
		q, err := decodeQoS(f)
		if err != nil {
			return nil, err
		}
		v.Mode, v.UploadKbit, v.DownloadKbit, v.GroupPriority = q.Mode, q.UploadKbit, q.DownloadKbit, q.GroupPriority
		if q.Devices != nil {
			v.Limits = q.Devices
		}
		m := &qos.Manager{Run: b.Run, StateDir: b.StateDir, LAN: gw.LAN().Name}
		if st, err := m.Stats(ctx); err != nil {
			v.StatsError = err.Error()
		} else {
			v.Stats = st
		}
	}
	if recent, err := diag.Recent(b.StateDir, 30); err == nil {
		for _, s := range recent {
			v.History = append(v.History, BandwidthPoint{Time: s.Time, Probes: s.Probes, Diagnoses: s.Diagnoses})
		}
	}
	return v, nil
}

// ---- firewall (response) ----

func (b *Backend) response(guardClient netip.Addr) (*response.Manager, func(), error) {
	gw, err := b.gateway()
	if err != nil {
		return nil, nil, err
	}
	cfg, err := response.LoadConfig(b.RespPath)
	if err != nil {
		return nil, nil, err
	}
	guard, err := response.NewGuard(gw, cfg, guardClient)
	if err != nil {
		return nil, nil, err
	}
	dir := b.path("response")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	db, err := response.OpenDB(filepath.Join(dir, "response.db"))
	if err != nil {
		return nil, nil, err
	}
	db.OSUser = osUser()
	var done []func()
	closeAll := func() {
		for _, f := range done {
			f()
		}
		db.Close()
	}
	m := &response.Manager{DB: db, Run: b.Run, Cfg: cfg, Guard: guard}
	if p := b.path("ids", "ids.db"); has(p) {
		if idb, err := ids.OpenDB(p); err == nil {
			done = append(done, func() { idb.Close() })
			m.Alerts = idb.HasEvent
		}
	}
	if p := b.path("dns", "dns.db"); has(p) {
		if ddb, err := dnsfilter.OpenDB(p); err == nil {
			done = append(done, func() { ddb.Close() })
			m.Domains = dnsDomains{ddb}
		}
	}
	return m, closeAll, nil
}

type dnsDomains struct{ db *dnsfilter.DB }

func (d dnsDomains) Deny(now time.Time, domain, reason string, expires time.Time) (int64, error) {
	return d.db.AddRule(now, "deny", domain, "", reason, expires)
}

func (d dnsDomains) Remove(now time.Time, id int64) error {
	err := d.db.RemoveRule(now, id)
	if err != nil && strings.Contains(err.Error(), "no such active rule") {
		return nil // already expired or removed
	}
	return err
}

// FirewallView is the firewall screen.
type FirewallView struct {
	Mode        string            `json:"mode"`
	Active      int               `json:"active"`
	Pending     int               `json:"pending"`
	Protected   []string          `json:"protected"`
	TableLoaded bool              `json:"table_loaded"`
	Warning     string            `json:"warning,omitempty"`
	Actions     []response.Action `json:"actions"`
	MaxTTL      int               `json:"max_ttl_seconds"`
	DefaultTTL  int               `json:"default_ttl_seconds"`
}

// Firewall reports approved blocks, pending proposals and quarantine.
func (b *Backend) Firewall(ctx context.Context) (*FirewallView, error) {
	m, closeAll, err := b.response(netip.Addr{})
	if err != nil {
		return nil, err
	}
	defer closeAll()
	act, err := m.DB.Active()
	if err != nil {
		return nil, err
	}
	pend, _ := m.DB.List(1000, response.StatusPending)
	all, err := m.DB.List(200)
	if err != nil {
		return nil, err
	}
	enforced := 0
	for _, x := range act {
		if x.Kind != response.KindDomain {
			enforced++
		}
	}
	v := &FirewallView{Mode: "observe-only", Active: len(act), Pending: len(pend), Protected: []string{}, Actions: all,
		MaxTTL: m.Cfg.MaxTTLSeconds, DefaultTTL: m.Cfg.DefaultTTLSeconds}
	if v.Actions == nil {
		v.Actions = []response.Action{}
	}
	if len(act) > 0 {
		v.Mode = "enforcing administrator-approved actions"
	}
	for _, p := range m.Guard.Protected() {
		v.Protected = append(v.Protected, p.String())
	}
	_, terr := b.Run.Run(ctx, "", "nft", "list", "table", "ip", response.Table)
	v.TableLoaded = terr == nil
	switch {
	case enforced > 0 && !v.TableLoaded:
		v.Warning = "actions are active but the firewall table is missing; reconcile is needed"
	case enforced == 0 && v.TableLoaded:
		v.Warning = "the firewall table is loaded but no action is active; reconcile or release-all is needed"
	}
	return v, nil
}

// FirewallAudit returns the response audit trail.
func (b *Backend) FirewallAudit(limit int) ([]response.AuditEntry, error) {
	m, closeAll, err := b.response(netip.Addr{})
	if err != nil {
		return nil, err
	}
	defer closeAll()
	l, err := m.DB.AuditLog(limit, 0)
	if l == nil {
		l = []response.AuditEntry{}
	}
	return l, err
}

// ---- scanner ----

func (b *Backend) scanService() (*scan.Service, *scan.DB, *scan.EngineManager, string, error) {
	cfg, err := scan.LoadConfig(b.ScanPath)
	if err != nil {
		return nil, nil, nil, "", err
	}
	dir := b.path("scan")
	if cfg.DataDir != "" {
		dir = cfg.DataDir
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, nil, "", err
	}
	db, err := scan.OpenDB(filepath.Join(dir, "scan.db"))
	if err != nil {
		return nil, nil, nil, "", err
	}
	db.OSUser = osUser()
	eng := &scan.EngineManager{Run: b.Run, Dir: dir, Binary: cfg.Engine.Binary, DatabaseDir: cfg.Engine.DatabaseDir, MaxBytes: cfg.MaxBytes}
	svc := &scan.Service{Cfg: cfg, DB: db, Dir: dir, Clam: &scan.Clamd{Network: "unix", Address: eng.Socket()}, Engine: eng}
	if y := cfg.Yara; y != nil {
		svc.Yara = &scan.YaraScanner{Run: b.Run, Binary: y.Binary, Rules: y.Rules, SHA256: y.SHA256}
	}
	if err := svc.Init(); err != nil {
		db.Close()
		return nil, nil, nil, "", err
	}
	return svc, db, eng, dir, nil
}

// ScannerView is the file scanner screen.
type ScannerView struct {
	Engine     string         `json:"engine"`
	EngineNote string         `json:"engine_note,omitempty"`
	Yara       bool           `json:"yara"`
	YaraSHA256 string         `json:"yara_rules_sha256,omitempty"`
	Counts     map[string]int `json:"counts"`
	MaxBytes   int64          `json:"max_bytes"`
	PerMinute  int            `json:"uploads_per_minute"`
	TimeoutSec int            `json:"timeout_seconds"`
	Concurrent int            `json:"max_concurrent"`
	Held       map[string]int `json:"held"`
	Scans      []scan.Scan    `json:"scans"`
}

// Scanner reports the scan queue and results.
func (b *Backend) Scanner(ctx context.Context) (*ScannerView, error) {
	svc, db, _, dir, err := b.scanService()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	v := &ScannerView{Counts: map[string]int{}, Held: map[string]int{}, Scans: []scan.Scan{},
		MaxBytes: svc.Cfg.MaxBytes, PerMinute: svc.Cfg.RatePerMinute, TimeoutSec: svc.Cfg.TimeoutSeconds, Concurrent: svc.Cfg.MaxConcurrent}
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := svc.Clam.Ping(pctx); err != nil {
		v.Engine, v.EngineNote = "stopped", "starts on demand when a scan needs it"
	} else {
		v.Engine = "running"
		v.EngineNote, _ = svc.Clam.Version(pctx)
	}
	if svc.Yara != nil {
		v.Yara = true
		v.YaraSHA256, _ = svc.Yara.RulesHash()
	}
	if c, err := db.Counts(); err == nil && c != nil {
		v.Counts = c
	}
	for _, d := range []string{scan.LocQuarantine, scan.LocUnscanned} {
		if ents, _ := os.ReadDir(filepath.Join(dir, d)); len(ents) > 0 {
			v.Held[d] = len(ents)
		}
	}
	if l, err := db.List(100, ""); err == nil && l != nil {
		v.Scans = l
	}
	return v, nil
}

// ScanRecord returns one scan.
func (b *Backend) ScanRecord(id string) (*scan.Scan, error) {
	_, db, _, _, err := b.scanService()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	return db.Get(id)
}

// ---- endpoints ----

func (b *Backend) endpointService() (*endpoint.Service, func(), error) {
	cfg, err := endpoint.LoadConfig(b.EndpointPath)
	if err != nil {
		return nil, nil, err
	}
	dir := b.path("endpoint")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	db, err := endpoint.OpenDB(filepath.Join(dir, "endpoint.db"))
	if err != nil {
		return nil, nil, err
	}
	db.OSUser = osUser()
	return &endpoint.Service{Cfg: cfg, DB: db, Device: b.deviceInfo}, func() { db.Close() }, nil
}

// EndpointsView is the endpoint agents screen.
type EndpointsView struct {
	Agents   []endpoint.AgentView `json:"agents"`
	Counters map[string]int       `json:"counters"`
}

// Endpoints lists agents and their health.
func (b *Backend) Endpoints() (*EndpointsView, error) {
	svc, closeDB, err := b.endpointService()
	if err != nil {
		return nil, err
	}
	defer closeDB()
	a, err := svc.Agents()
	if err != nil {
		return nil, err
	}
	if a == nil {
		a = []endpoint.AgentView{}
	}
	c, _ := svc.DB.Counters()
	if c == nil {
		c = map[string]int{}
	}
	return &EndpointsView{Agents: a, Counters: c}, nil
}

// EndpointEvents lists stored endpoint events.
func (b *Backend) EndpointEvents(device, agentID string, limit int) ([]endpoint.EventView, error) {
	svc, closeDB, err := b.endpointService()
	if err != nil {
		return nil, err
	}
	defer closeDB()
	l, err := svc.Events(device, agentID, limit)
	if l == nil {
		l = []endpoint.EventView{}
	}
	return l, err
}
