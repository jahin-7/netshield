package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/go-pdf/fpdf"
)

// Format is an export format.
type Format string

// Export formats.
const (
	JSON Format = "json"
	CSV  Format = "csv"
	PDF  Format = "pdf"
)

// ContentType returns the media type and file extension for a format.
func (f Format) ContentType() (mime, ext string) {
	switch f {
	case JSON:
		return "application/json", "json"
	case CSV:
		return "text/csv; charset=utf-8", "csv"
	case PDF:
		return "application/pdf", "pdf"
	}
	return "", ""
}

// Render writes the report in the requested format.
func Render(r *Report, f Format) ([]byte, error) {
	switch f {
	case JSON:
		return json.MarshalIndent(r, "", "  ")
	case CSV:
		return renderCSV(r)
	case PDF:
		return renderPDF(r)
	}
	return nil, fmt.Errorf("unknown export format %q", f)
}

// safeCell stops a spreadsheet from running device names, domains or alert
// text as a formula: a leading = + - @ tab or CR gets a quote in front.
func safeCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func renderCSV(r *Report) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	row := func(c ...string) {
		for i := range c {
			c[i] = safeCell(c[i])
		}
		_ = w.Write(c)
	}
	row("report", string(r.Kind), r.Title)
	row("subject", r.Subject)
	row("generated_at_utc", r.GeneratedAt.UTC().Format(time.RFC3339))
	row("window_from_utc", r.From.UTC().Format(time.RFC3339))
	row("window_to_utc", r.To.UTC().Format(time.RFC3339))
	row("display_timezone", r.Timezone)
	row()
	row("coverage", "source", "status", "records", "first_utc", "last_utc", "hours_with_data", "hours_in_window", "note")
	for _, c := range r.Coverage {
		row("coverage", c.Source, c.Status, itoa(c.Records), c.First, c.Last, itoa(c.HoursWith), itoa(c.HoursIn), c.Note)
	}
	for _, m := range r.Warnings {
		row("warning", m)
	}
	for _, s := range r.Sections {
		for _, t := range s.Tables {
			row()
			row(append([]string{"columns", s.Title, s.Basis, t.Name}, t.Columns...)...)
			for _, rw := range t.Rows {
				row(append([]string{"row", s.Title, s.Basis, t.Name}, rw...)...)
			}
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

func renderPDF(r *Report) ([]byte, error) {
	p := fpdf.New("L", "mm", "A4", "")
	p.SetMargins(10, 12, 10)
	p.SetAutoPageBreak(true, 12)
	p.SetTitle(r.Title, true)
	// Fixed dates and sorted catalogue so the same data renders the same file.
	p.SetCreationDate(r.GeneratedAt)
	p.SetModificationDate(r.GeneratedAt)
	p.SetCatalogSort(true)
	tr := p.UnicodeTranslatorFromDescriptor("")
	clean := func(s string) string {
		s = tr(s)
		return strings.Map(func(c rune) rune {
			if c < 0x20 || c == 0x7f {
				return ' '
			}
			return c
		}, s)
	}
	p.SetFooterFunc(func() {
		p.SetY(-9)
		p.SetFont("Helvetica", "I", 7)
		p.CellFormat(0, 4, clean(fmt.Sprintf("%s - generated %s UTC - page %d", r.Title, r.GeneratedAt.UTC().Format("2006-01-02 15:04"), p.PageNo())), "", 0, "C", false, 0, "")
	})
	p.AddPage()
	width, _ := p.GetPageSize()
	usable := width - 20

	p.SetFont("Helvetica", "B", 16)
	p.CellFormat(0, 8, clean(r.Title), "", 1, "L", false, 0, "")
	p.SetFont("Helvetica", "", 9)
	meta := fmt.Sprintf("Window: %s to %s UTC. Display timezone: %s. Generated %s UTC. Stored data only; gaps are listed, not filled.",
		r.From.UTC().Format("2006-01-02 15:04"), r.To.UTC().Format("2006-01-02 15:04"), r.Timezone, r.GeneratedAt.UTC().Format("2006-01-02 15:04"))
	if r.Subject != "" {
		meta = "Subject: " + r.Subject + ". " + meta
	}
	p.MultiCell(usable, 4.5, clean(meta), "", "L", false)
	p.Ln(2)

	heading := func(s string) {
		p.SetFont("Helvetica", "B", 12)
		p.CellFormat(0, 7, clean(s), "", 1, "L", false, 0, "")
	}
	heading("Data coverage")
	table(p, clean, usable, []string{"source", "status", "records", "first (UTC)", "last (UTC)", "hours with data", "note"}, coverageRows(r))
	if len(r.Warnings) > 0 {
		p.Ln(2)
		heading("Warnings")
		p.SetFont("Helvetica", "", 9)
		for _, m := range r.Warnings {
			p.MultiCell(usable, 4.5, clean("- "+m), "", "L", false)
		}
	}
	for _, s := range r.Sections {
		p.Ln(3)
		heading(fmt.Sprintf("%s [%s]", s.Title, s.Basis))
		if s.Note != "" {
			p.SetFont("Helvetica", "I", 9)
			p.MultiCell(usable, 4.5, clean(s.Note), "", "L", false)
		}
		for _, t := range s.Tables {
			p.Ln(1)
			p.SetFont("Helvetica", "B", 9)
			p.CellFormat(0, 5, clean(t.Name), "", 1, "L", false, 0, "")
			if len(t.Rows) == 0 {
				p.SetFont("Helvetica", "I", 9)
				p.CellFormat(0, 5, "no records", "", 1, "L", false, 0, "")
				continue
			}
			table(p, clean, usable, t.Columns, t.Rows)
		}
	}
	var buf bytes.Buffer
	if err := p.Output(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func coverageRows(r *Report) [][]string {
	var rows [][]string
	for _, c := range r.Coverage {
		h := ""
		if c.HoursIn > 0 {
			h = fmt.Sprintf("%d of %d", c.HoursWith, c.HoursIn)
		}
		rows = append(rows, []string{c.Source, c.Status, itoa(c.Records), c.First, c.Last, h, c.Note})
	}
	return rows
}

// table draws a table with wrapped cells. Nothing is truncated.
func table(p *fpdf.Fpdf, clean func(string) string, usable float64, cols []string, rows [][]string) {
	n := len(cols)
	if n == 0 {
		return
	}
	w := usable / float64(n)
	const lh = 4.0
	draw := func(cells []string, bold bool) {
		style := ""
		if bold {
			style = "B"
		}
		p.SetFont("Helvetica", style, 8)
		lines := 1
		parts := make([][][]byte, n)
		for i := 0; i < n; i++ {
			c := ""
			if i < len(cells) {
				c = clean(cells[i])
			}
			parts[i] = p.SplitLines([]byte(c), w-2)
			lines = max(lines, len(parts[i]))
		}
		h := float64(lines)*lh + 1
		if p.GetY()+h > 198 {
			p.AddPage()
		}
		x, y := p.GetXY()
		for i := 0; i < n; i++ {
			p.Rect(x+float64(i)*w, y, w, h, "D")
			p.SetXY(x+float64(i)*w+1, y+0.5)
			for _, ln := range parts[i] {
				p.CellFormat(w-2, lh, string(ln), "", 2, "L", false, 0, "")
			}
		}
		p.SetXY(x, y+h)
	}
	p.SetFillColor(235, 235, 235)
	draw(cols, true)
	for _, r := range rows {
		draw(r, false)
	}
}
