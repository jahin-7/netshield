// Package diag measures why the network is slow and explains the most likely
// cause with explicit evidence. It never labels a problem "ISP fault" from a
// single measurement, and it records anything it cannot measure as
// unavailable instead of inventing it.
package diag

import "time"

// Confidence labels a diagnosis.
type Confidence string

// The four confidence labels shown to the user.
const (
	Confirmed    Confidence = "Confirmed measurement"
	Likely       Confidence = "Likely"
	Possible     Confidence = "Possible"
	Insufficient Confidence = "Insufficient evidence"
)

// Class says what a probe measures.
type Class string

// Probe classes.
const (
	ClassLANDevice Class = "lan-device" // NetShield to a LAN device
	ClassUpstream  Class = "upstream"   // NetShield to the WAN next hop
	ClassExternal  Class = "external"   // NetShield to an independent public target
	ClassDNS       Class = "dns"
	ClassTCP       Class = "tcp"
)

// Probe is one measurement.
type Probe struct {
	Class     Class   `json:"class"`
	Name      string  `json:"name"`
	Target    string  `json:"target"`
	Medium    string  `json:"medium,omitempty"`  // lan-device: wired, wifi or unknown
	Primary   bool    `json:"primary,omitempty"` // dns: the resolver clients use
	OK        bool    `json:"ok"`
	Sent      int     `json:"sent,omitempty"`
	Recv      int     `json:"recv,omitempty"`
	LossPct   float64 `json:"loss_pct,omitempty"`
	RTTAvgMS  float64 `json:"rtt_avg_ms,omitempty"`
	RTTP95MS  float64 `json:"rtt_p95_ms,omitempty"`
	RTTMaxMS  float64 `json:"rtt_max_ms,omitempty"`
	JitterMS  float64 `json:"jitter_ms,omitempty"`
	LatencyMS float64 `json:"latency_ms,omitempty"` // dns and tcp
	Error     string  `json:"error,omitempty"`
}

// IfaceCounters are error and drop counters for one interface.
type IfaceCounters struct {
	Name      string `json:"name"`
	RxErrors  int64  `json:"rx_errors"`
	TxErrors  int64  `json:"tx_errors"`
	RxDropped int64  `json:"rx_dropped"`
	TxDropped int64  `json:"tx_dropped"`
}

// Host is the health of the NetShield machine itself.
type Host struct {
	CPUBusyPct float64         `json:"cpu_busy_pct"`
	Load1      float64         `json:"load1"`
	MemAvailMB int64           `json:"mem_avail_mb"`
	Ifaces     []IfaceCounters `json:"ifaces,omitempty"`
}

// Link is what ethtool or iw reports for an interface.
type Link struct {
	Iface  string `json:"iface"`
	Kind   string `json:"kind"` // ethernet or wifi
	Detail string `json:"detail"`
}

// Unavailable records data that could not be collected, and why.
type Unavailable struct {
	Item   string `json:"item"`
	Reason string `json:"reason"`
}

// Bloat is one latency-under-load measurement.
type Bloat struct {
	Time          time.Time `json:"time"`
	Server        string    `json:"server"`
	Scheduler     string    `json:"scheduler,omitempty"`
	UnloadedAvgMS float64   `json:"unloaded_avg_ms"`
	UnloadedP95MS float64   `json:"unloaded_p95_ms"`
	LoadedAvgMS   float64   `json:"loaded_avg_ms"`
	LoadedP95MS   float64   `json:"loaded_p95_ms"`
	UpMbit        float64   `json:"up_mbit"`
	DownMbit      float64   `json:"down_mbit"`
	DurationS     int       `json:"duration_s"`
}

// Snapshot is everything measured in one run.
type Snapshot struct {
	Time        time.Time     `json:"time"`
	Probes      []Probe       `json:"probes"`
	Host        Host          `json:"host"`
	Links       []Link        `json:"links,omitempty"`
	Routes      []string      `json:"routes,omitempty"`
	Bloat       *Bloat        `json:"bloat,omitempty"`
	Unavailable []Unavailable `json:"unavailable,omitempty"`
	Diagnoses   []Diagnosis   `json:"diagnoses,omitempty"`
}

// Diagnosis is one conclusion with its evidence.
type Diagnosis struct {
	ID         string     `json:"id"`
	Title      string     `json:"title"`
	Confidence Confidence `json:"confidence"`
	Evidence   []string   `json:"evidence"`
	Affected   []string   `json:"affected,omitempty"`
	NextTest   string     `json:"next_test"`
}

// Thresholds decide when a measurement counts as degraded.
type Thresholds struct {
	LossPct       float64 `json:"loss_pct"`
	LANRTTMS      float64 `json:"lan_rtt_ms"`
	UpstreamRTTMS float64 `json:"upstream_rtt_ms"`
	ExternalRTTMS float64 `json:"external_rtt_ms"`
	DNSMS         float64 `json:"dns_ms"`
	CPUBusyPct    float64 `json:"cpu_busy_pct"`
	MinMemMB      int64   `json:"min_mem_mb"`
	MinExternal   int     `json:"min_external_targets"`
	BloatRatio    float64 `json:"bloat_ratio"`
	BloatDeltaMS  float64 `json:"bloat_delta_ms"`
}

// DefaultThresholds are conservative defaults for a home connection.
func DefaultThresholds() Thresholds {
	return Thresholds{LossPct: 5, LANRTTMS: 20, UpstreamRTTMS: 50, ExternalRTTMS: 150, DNSMS: 500,
		CPUBusyPct: 90, MinMemMB: 200, MinExternal: 3, BloatRatio: 5, BloatDeltaMS: 50}
}
