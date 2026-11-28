package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/jahin-7/netshield/internal/corr"
	"github.com/jahin-7/netshield/internal/diag"
	"github.com/jahin-7/netshield/internal/dnsfilter"
	"github.com/jahin-7/netshield/internal/endpoint"
	"github.com/jahin-7/netshield/internal/ids"
	"github.com/jahin-7/netshield/internal/report"
	"github.com/jahin-7/netshield/internal/response"
)

// DefaultReportTZ is the display timezone when none is configured.
const DefaultReportTZ = "Asia/Dhaka"

const (
	maxReportWindow = 93 * 24 * time.Hour
	readCap         = 200000 // records read per source; more is reported as truncated
)

// ReportLoc returns the configured display timezone.
func (b *Backend) ReportLoc() (*time.Location, error) {
	name := b.ReportTZ
	if name == "" {
		name = DefaultReportTZ
	}
	return time.LoadLocation(name)
}

func (b *Backend) reportStore() *report.Store { return &report.Store{Dir: b.path("reports")} }

// ReportInput reads everything stored for the window. A source that is not
// set up, or that cannot be read, is recorded as such; it is never replaced
// by zeros.
func (b *Backend) ReportInput(kind report.Kind, from, to time.Time, subject string) (report.Input, error) {
	loc, err := b.ReportLoc()
	if err != nil {
		return report.Input{}, fmt.Errorf("report timezone: %w", err)
	}
	in := report.Input{Kind: kind, From: from, To: to, Now: b.now(), Loc: loc, Subject: subject, Sources: map[string]report.SourceState{}}
	src := func(name string, configured bool, err error) bool {
		st := report.SourceState{Configured: configured}
		if err != nil {
			st.Configured, st.Err = true, err.Error()
		}
		in.Sources[name] = st
		return configured && err == nil
	}
	f, t := from.Unix(), to.Unix()
	inWin := func(a, z int64) bool { return z >= f && a < t }
	forSubject := func(ips ...string) bool {
		if subject == "" {
			return true
		}
		for _, ip := range ips {
			if ip == subject {
				return true
			}
		}
		return false
	}

	// diagnostics: snapshots are files; the store keeps a bounded number.
	if has(b.path("diag")) {
		snaps, err := diag.Recent(b.StateDir, 1<<20)
		if src(report.SrcDiag, true, err) {
			for _, s := range snaps {
				if inWin(s.Time.Unix(), s.Time.Unix()) {
					in.Diag = append(in.Diag, s)
				}
			}
			if len(snaps) > 0 && snaps[len(snaps)-1].Time.After(from) {
				in.Truncated = append(in.Truncated, report.SrcDiag+" (the diagnostics store keeps only the newest runs)")
			}
		}
	} else {
		src(report.SrcDiag, b.DiagPath != "", nil)
	}

	if db, err := b.idsDB(); err != nil {
		src(report.SrcIDS, true, err)
	} else if db == nil {
		src(report.SrcIDS, b.IDSPath != "", nil)
	} else {
		l, err := db.ListEvents(ids.EventFilter{IncludeSuppressed: true, Limit: readCap})
		db.Close()
		if src(report.SrcIDS, true, err) {
			for _, e := range l {
				if inWin(e.Time, e.LastTime) && forSubject(e.DeviceIP, e.SrcIP, e.DstIP) {
					in.IDS = append(in.IDS, e)
				}
			}
			if len(l) >= readCap {
				in.Truncated = append(in.Truncated, report.SrcIDS)
			}
		}
	}

	if p := b.path("corr", "corr.db"); !has(p) {
		src(report.SrcFindings, b.CorrPath != "", nil)
	} else if db, err := corr.OpenDB(p); err != nil {
		src(report.SrcFindings, true, err)
	} else {
		l, err := db.ListFindings(corr.FindingFilter{Limit: readCap})
		db.Close()
		if src(report.SrcFindings, true, err) {
			for _, x := range l {
				if inWin(x.TS, x.LastTS) && forSubject(x.DeviceIP) {
					in.Findings = append(in.Findings, x)
				}
			}
			if len(l) >= readCap {
				in.Truncated = append(in.Truncated, report.SrcFindings)
			}
		}
	}

	if db, err := b.dnsDB(); err != nil {
		src(report.SrcDNS, true, err)
	} else if db == nil {
		src(report.SrcDNS, b.DNSPath != "", nil)
	} else {
		var q []dnsfilter.QueryRecord
		if subject != "" {
			q, err = db.Queries(subject, f, t)
		} else {
			q, err = db.Window(f, t, readCap)
		}
		db.Close()
		if src(report.SrcDNS, true, err) {
			in.DNS = q
			if (subject != "" && len(q) >= 5000) || len(q) >= readCap {
				in.Truncated = append(in.Truncated, report.SrcDNS)
			}
		}
	}

	if p := filepath.Join(b.path("endpoint"), "endpoint.db"); !has(p) {
		src(report.SrcEndpoint, b.EndpointPath != "", nil)
	} else if db, err := endpoint.OpenDB(p); err != nil {
		src(report.SrcEndpoint, true, err)
	} else {
		l, err := db.Events("", readCap)
		db.Close()
		if src(report.SrcEndpoint, true, err) {
			for _, e := range l {
				if inWin(e.Time.Unix(), e.Time.Unix()) {
					in.Endpoint = append(in.Endpoint, e)
				}
			}
			if len(l) >= readCap {
				in.Truncated = append(in.Truncated, report.SrcEndpoint)
			}
		}
	}

	if p := filepath.Join(b.path("response"), "response.db"); !has(p) {
		src(report.SrcResponse, b.RespPath != "", nil)
	} else if db, err := response.OpenDB(p); err != nil {
		src(report.SrcResponse, true, err)
	} else {
		l, err := db.List(readCap)
		db.Close()
		if src(report.SrcResponse, true, err) {
			for _, a := range l {
				if inWin(a.CreatedAt.Unix(), a.CreatedAt.Unix()) && forSubject(a.IP, a.Target) {
					in.Actions = append(in.Actions, a)
				}
			}
		}
	}

	if has(b.path("netshield.db")) {
		l, err := b.Devices()
		if src(report.SrcDevices, true, err) {
			for _, d := range l {
				if forSubject(d.IP) {
					in.Devices = append(in.Devices, d)
				}
			}
		}
	} else {
		src(report.SrcDevices, false, nil)
	}
	return in, nil
}

// GenerateReport builds and stores one report. A non-empty id names a
// scheduled report; an existing one is left alone.
func (b *Backend) GenerateReport(kind report.Kind, from, to time.Time, subject, id string) (string, *report.Report, error) {
	if !kind.Valid() {
		return "", nil, fmt.Errorf("unknown report kind %q", kind)
	}
	if to.Sub(from) > maxReportWindow {
		return "", nil, fmt.Errorf("a report window is at most %d days", int(maxReportWindow.Hours()/24))
	}
	if to.After(b.now()) {
		return "", nil, errors.New("a report cannot cover time that has not happened yet")
	}
	in, err := b.ReportInput(kind, from, to, subject)
	if err != nil {
		return "", nil, err
	}
	r, err := report.Build(in)
	if err != nil {
		return "", nil, err
	}
	if id == "" {
		id = report.NewID(kind, b.now())
	}
	if err := b.reportStore().Save(id, r); err != nil {
		return "", nil, err
	}
	return id, r, nil
}

// RunDueReports builds the scheduled report for every template whose latest
// finished period has no report yet. It returns the IDs it created.
func (b *Backend) RunDueReports() ([]string, error) {
	loc, err := b.ReportLoc()
	if err != nil {
		return nil, err
	}
	var made []string
	var errs []error
	for _, k := range report.Scheduled {
		from, to, ok := report.DueWindow(k, b.now(), loc)
		if !ok {
			continue
		}
		id := report.ScheduledID(k, from)
		if b.reportStore().Has(id) {
			continue
		}
		if _, _, err := b.GenerateReport(k, from, to, "", id); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", k, err))
			continue
		}
		made = append(made, id)
	}
	return made, errors.Join(errs...)
}

func (s *Server) reportRoutes() {
	m := s.mux
	m.HandleFunc("GET /api/v1/reports", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		l, damaged, err := s.Backend.reportStore().List()
		if err != nil {
			serverError(w, r, err)
			return
		}
		tz := s.Backend.ReportTZ
		if tz == "" {
			tz = DefaultReportTZ
		}
		writeJSON(w, 200, map[string]any{"reports": l, "kinds": report.Kinds, "timezone": tz, "damaged_files": damaged, "as_of": s.Backend.now()})
	}))
	m.HandleFunc("POST /api/v1/reports", s.change("report-generate", func(w http.ResponseWriter, r *http.Request, u *Session) {
		var in struct {
			Kind    report.Kind `json:"kind"`
			From    time.Time   `json:"from"`
			To      time.Time   `json:"to"`
			Subject string      `json:"subject"`
		}
		if !s.decode(w, r, &in) {
			return
		}
		in.Subject = strings.TrimSpace(in.Subject)
		if in.Kind == report.Incident {
			if _, err := netip.ParseAddr(in.Subject); err != nil {
				fail(w, http.StatusBadRequest, "bad-request", "an incident report needs a device IP address")
				return
			}
		} else if in.Subject != "" {
			fail(w, http.StatusBadRequest, "bad-request", "only an incident report takes a device")
			return
		}
		note(r, "kind", in.Kind)
		note(r, "subject", in.Subject)
		note(r, "from", in.From.UTC().Format(time.RFC3339))
		note(r, "to", in.To.UTC().Format(time.RFC3339))
		id, rep, err := s.Backend.GenerateReport(in.Kind, in.From, in.To, in.Subject, "")
		if err != nil {
			note(r, "error", err.Error())
			userError(w, err)
			return
		}
		note(r, "id", id)
		writeJSON(w, 201, map[string]any{"id": id, "report": rep})
	}))
	m.HandleFunc("GET /api/v1/reports/{id}", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		id := r.PathValue("id")
		rep, err := s.Backend.reportStore().Get(id)
		if errors.Is(err, report.ErrNotFound) {
			fail(w, http.StatusNotFound, "not-found", "no such report")
			return
		}
		if err != nil {
			serverError(w, r, err)
			return
		}
		format := report.Format(r.URL.Query().Get("format"))
		if format == "" {
			writeJSON(w, 200, map[string]any{"id": id, "report": rep})
			return
		}
		mime, ext := format.ContentType()
		if mime == "" {
			fail(w, http.StatusBadRequest, "bad-request", "format must be json, csv or pdf")
			return
		}
		data, err := report.Render(rep, format)
		if err != nil {
			serverError(w, r, err)
			return
		}
		// An export is recorded before the bytes leave, and refused if the
		// record cannot be written.
		if err := s.Auth.Audit(u.User, u.Role, clientAddr(r), "report-export", map[string]any{"id": id, "format": string(format), "bytes": len(data)}); err != nil {
			serverError(w, r, err)
			return
		}
		w.Header().Set("Content-Type", mime)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="netshield-%s.%s"`, id, ext))
		w.Header().Set("Content-Length", fmt.Sprint(len(data)))
		w.Write(data)
	}))
}
