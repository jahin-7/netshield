package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jahin-7/netshield/internal/report"
)

func reportReq(r *rig, kind string, from, to time.Time, subject string) map[string]any {
	return map[string]any{"kind": kind, "from": from.UTC().Format(time.RFC3339), "to": to.UTC().Format(time.RFC3339), "subject": subject}
}

func TestReportsGenerateListExportAndAudit(t *testing.T) {
	r := newRig(t)
	asec := r.user("alice", RoleAdmin, adminPW)
	vsec := r.user("victor", RoleViewer, viewerPW)
	seedDevice(t, r)
	if w := r.do(nil, "GET", "/api/v1/reports", nil, nil); w.Code != 401 {
		t.Fatalf("unauthenticated list: %d", w.Code)
	}
	admin := r.login("alice", adminPW, asec)
	r.now = r.now.Add(time.Minute)
	viewer := r.login("victor", viewerPW, vsec)
	from, to := r.now.Add(-26*time.Hour), r.now.Add(-2*time.Hour)

	if w := viewer.post("/api/v1/reports", reportReq(r, "daily-ops", from, to, "")); w.Code != 403 {
		t.Fatalf("viewer generated a report: %d", w.Code)
	}
	w := admin.post("/api/v1/reports", reportReq(r, "daily-ops", from, to, ""))
	if w.Code != 201 {
		t.Fatalf("generate: %d %s", w.Code, w.Body)
	}
	var made struct {
		ID     string
		Report report.Report
	}
	json.Unmarshal(w.Body.Bytes(), &made)
	if made.ID == "" || made.Report.Timezone != "Asia/Dhaka" {
		t.Fatalf("unexpected result %+v", made)
	}
	// Nothing but a device inventory is set up here: every other source must be a gap.
	for _, c := range made.Report.Coverage {
		if c.Source != report.SrcDevices && c.Status != report.CovNotConfigured {
			t.Errorf("%s shown as %s on an empty machine", c.Source, c.Status)
		}
	}

	w = r.do(viewer, "GET", "/api/v1/reports", nil, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), made.ID) {
		t.Fatalf("viewer list: %d %s", w.Code, w.Body)
	}
	for format, magic := range map[string]string{"json": "{", "csv": "report,", "pdf": "%PDF-"} {
		w = r.do(viewer, "GET", "/api/v1/reports/"+made.ID+"?format="+format, nil, nil)
		if w.Code != 200 || !strings.HasPrefix(w.Body.String(), magic) {
			t.Fatalf("%s export: %d %.40q", format, w.Code, w.Body)
		}
		if !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
			t.Errorf("%s export is not an attachment", format)
		}
	}
	if w = r.do(viewer, "GET", "/api/v1/reports/"+made.ID+"?format=docx", nil, nil); w.Code != 400 {
		t.Errorf("bad format: %d", w.Code)
	}
	for _, id := range []string{"nothing", "..%2f..%2fdashboard", "m-x-1"} {
		if w = r.do(viewer, "GET", "/api/v1/reports/"+id, nil, nil); w.Code != 404 && w.Code != 400 {
			t.Errorf("id %q: %d", id, w.Code)
		}
	}

	log, _ := r.auth.AuditLog(100)
	ev := map[string]int{}
	for _, e := range log {
		ev[e.Event]++
		if e.Event == "report-export" && (e.User != "victor" || !strings.Contains(string(e.Detail), made.ID)) {
			t.Errorf("export audit lacks actor or id: %+v %s", e, e.Detail)
		}
	}
	if ev["report-generate"] != 1 || ev["report-export"] != 3 || ev["refused-forbidden"] == 0 {
		t.Errorf("audit events %v", ev)
	}
}

func TestReportRequestRules(t *testing.T) {
	r := newRig(t)
	asec := r.user("alice", RoleAdmin, adminPW)
	admin := r.login("alice", adminPW, asec)
	to := r.now.Add(-time.Hour)
	cases := map[string]map[string]any{
		"unknown kind":      reportReq(r, "nope", to.Add(-time.Hour), to, ""),
		"future":            reportReq(r, "daily-ops", to, r.now.Add(time.Hour), ""),
		"inverted":          reportReq(r, "daily-ops", to, to.Add(-time.Hour), ""),
		"too long":          reportReq(r, "weekly-network", to.AddDate(0, 0, -100), to, ""),
		"incident no ip":    reportReq(r, "incident", to.Add(-time.Hour), to, ""),
		"incident bad ip":   reportReq(r, "incident", to.Add(-time.Hour), to, "not-an-ip; rm"),
		"daily with device": reportReq(r, "daily-ops", to.Add(-time.Hour), to, "10.99.1.11"),
	}
	for name, body := range cases {
		if w := admin.post("/api/v1/reports", body); w.Code < 400 || w.Code > 422 {
			t.Errorf("%s accepted: %d %s", name, w.Code, w.Body)
		}
	}
	if w := admin.post("/api/v1/reports", reportReq(r, "incident", to.Add(-time.Hour), to, "10.99.1.11")); w.Code != 201 {
		t.Errorf("valid incident refused: %d %s", w.Code, w.Body)
	}
}

func TestRunDueReportsIsIdempotent(t *testing.T) {
	r := newRig(t)
	b := r.srv.Backend
	first, err := b.RunDueReports()
	if err != nil || len(first) != len(report.Scheduled) {
		t.Fatalf("first run: %v %v", first, err)
	}
	again, err := b.RunDueReports()
	if err != nil || len(again) != 0 {
		t.Fatalf("second run built %v (%v)", again, err)
	}
	r.now = r.now.Add(48 * time.Hour) // a missed stretch: one catch-up per template, not one per day
	third, _ := b.RunDueReports()
	if len(third) == 0 || len(third) > len(report.Scheduled) {
		t.Fatalf("catch-up built %v", third)
	}
}

func TestBadTimezoneIsAnErrorNotUTC(t *testing.T) {
	r := newRig(t)
	r.srv.Backend.ReportTZ = "Mars/Olympus"
	if _, _, err := r.srv.Backend.GenerateReport(report.DailyOps, r.now.Add(-48*time.Hour), r.now.Add(-24*time.Hour), "", ""); err == nil {
		t.Fatal("an unknown timezone was silently replaced")
	}
}
