# Report schema (phase 10.5, step A)

Reports are built by `internal/report` from values NetShield already stored. The builder never measures, never estimates and never fills a gap.

## Templates

| Kind | Window | Content |
|---|---|---|
| `daily-ops` | one local day | probe statistics, devices, IDS and endpoint counts, firewall responses |
| `weekly-network` | Monday to Monday | probe statistics, latency under load, diagnoses, NetShield host health, devices |
| `weekly-security` | Monday to Monday | IDS counts and top signatures, DNS decisions, correlated findings, firewall responses |
| `monthly-owner` | calendar month | the daily-ops content plus correlated findings |
| `incident` | on demand, one device | everything stored about one device address in the window, plus an alert timeline |

Scheduled reports are built at 07:00 in the report timezone (default `Asia/Dhaka`, flag `--report-tz`) by `netshieldd reports-due`, which a timer runs. A scheduled report is named after its template and window start, so a period is built once. After downtime only the latest finished period of each template is built (one catch-up, not one per missed day). On-demand windows are at most 93 days and cannot end in the future.

## JSON layout (schema 1)

```
schema        1
kind          template name
title, subject
generated_at, from, to       RFC 3339, UTC
timezone      how people-readable cells are shown; data stays UTC
coverage[]    {source, status, records, first, last, hours_with_data, hours_in_window, note}
warnings[]    plain sentences
sections[]    {title, basis: "measured"|"inferred", note, tables[]{name, columns[], rows[][]}}
```

Coverage status: `ok`, `no-data` (the source works but stored nothing in the window), `not-configured` (the subsystem is not set up here), `error` (it could not be read; the note says why). Every status other than `ok` produces a warning, and a missing source never produces a section of zeros.

## Rules the builder follows

- **Measured and inferred are separate.** Correlated findings and diagnoses are `inferred`; counts, probe statistics and inventories are `measured`. Diagnoses keep their own confidence label.
- **Suppressed IDS alerts are not counted;** the number suppressed is stated.
- **Truncation is reported.** A source with more records than were read (200,000 per source, 5,000 for one device's DNS) gets a warning that its counts are lower bounds. The diagnostics store keeps only the newest runs, so a long window can show fewer hours than it spans; the coverage line says how many.
- **No payloads.** Reports contain metadata that is already stored (names, addresses, signatures, domains), nothing else.

## Exports

| Format | Notes |
|---|---|
| JSON | the stored report, unchanged |
| CSV | one file: metadata rows, coverage rows, warnings, then each table with a `columns` row and `row` rows. Cells that start with `=`, `+`, `-`, `@`, tab or CR get a leading `'`, because device names and domains come from the network and a spreadsheet would otherwise run them as formulas |
| PDF | pure Go (`go-pdf/fpdf`), A4 landscape, wrapped cells, nothing truncated. Non-Latin-1 characters are shown as `?`; use JSON or CSV for exact text. The same report always renders the same bytes |

## Access and audit

- Listing and downloading need a signed-in session (viewer or admin). Generating needs an admin, the CSRF token and a same-origin request, like every other change.
- `report-generate` and `report-export` are audit records with user, address, report ID and format. An export is refused if its audit record cannot be written.
- Report IDs are checked against `^[a-z0-9-]{1,80}$`; files are written mode 600 in `<state>/reports/`, at most 1000 are kept, and a damaged file is counted and skipped, not hidden.
- Reports hold device names and addresses. Backups that contain `<state>/reports/` must be encrypted (see the backup step).
