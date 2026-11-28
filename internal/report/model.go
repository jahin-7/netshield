// Package report builds daily, weekly, monthly and incident reports from
// values NetShield has already stored. It never measures anything itself and
// never fills a gap: a source with no data is listed as a coverage gap.
package report

import "time"

// SchemaVersion is the version of the JSON layout; see docs/REPORT_SCHEMA.md.
const SchemaVersion = 1

// Kind names a report template.
type Kind string

// Report templates.
const (
	DailyOps      Kind = "daily-ops"
	WeeklyNetwork Kind = "weekly-network"
	WeeklySec     Kind = "weekly-security"
	MonthlyOwner  Kind = "monthly-owner"
	Incident      Kind = "incident"
)

// Kinds lists every template.
var Kinds = []Kind{DailyOps, WeeklyNetwork, WeeklySec, MonthlyOwner, Incident}

// Valid reports whether k is a known template.
func (k Kind) Valid() bool {
	for _, v := range Kinds {
		if v == k {
			return true
		}
	}
	return false
}

// Coverage status values.
const (
	CovOK            = "ok"
	CovNoData        = "no-data"        // source works but stored nothing in the window
	CovNotConfigured = "not-configured" // subsystem is not set up on this machine
	CovError         = "error"          // source could not be read
)

// Coverage says how much stored evidence backs a report for one source.
type Coverage struct {
	Source    string `json:"source"`
	Status    string `json:"status"`
	Records   int    `json:"records"`
	First     string `json:"first,omitempty"` // RFC 3339, UTC
	Last      string `json:"last,omitempty"`
	HoursWith int    `json:"hours_with_data,omitempty"` // hourly time series only
	HoursIn   int    `json:"hours_in_window,omitempty"`
	Note      string `json:"note,omitempty"`
}

// Basis says whether a section holds stored measurements or conclusions drawn
// from them.
const (
	Measured = "measured"
	Inferred = "inferred"
)

// Table is a rectangular block of text cells.
type Table struct {
	Name    string     `json:"name"`
	Columns []string   `json:"columns"`
	Rows    [][]string `json:"rows"`
}

// Section groups tables that share a basis.
type Section struct {
	Title  string  `json:"title"`
	Basis  string  `json:"basis"`
	Note   string  `json:"note,omitempty"`
	Tables []Table `json:"tables"`
}

// Report is a finished report. Data timestamps are UTC; Timezone is only how
// the people-readable cells are shown.
type Report struct {
	Schema      int        `json:"schema"`
	Kind        Kind       `json:"kind"`
	Title       string     `json:"title"`
	Subject     string     `json:"subject,omitempty"` // incident: the device address
	GeneratedAt time.Time  `json:"generated_at"`
	From        time.Time  `json:"from"`
	To          time.Time  `json:"to"`
	Timezone    string     `json:"timezone"`
	Coverage    []Coverage `json:"coverage"`
	Warnings    []string   `json:"warnings"`
	Sections    []Section  `json:"sections"`
}
