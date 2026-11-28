import { useState } from "react";
import { ApiError, api } from "../api/client";
import { ReportList, ReportMade, ReportView, type ReportBody, type ReportSummary } from "../api/schemas";
import { useIsAdmin } from "../auth";
import { ActionDialog, Badge, Card, Empty, Gate, Page, Table } from "../components/ui";
import { fmtISO, utcISO } from "../format";
import { useResource } from "../hooks";

const KIND_LABEL: Record<string, string> = {
  "daily-ops": "Daily operations",
  "weekly-network": "Weekly network health",
  "weekly-security": "Weekly security",
  "monthly-owner": "Monthly owner summary",
  incident: "Incident (one device)",
};
const covTone = (s: string) => (({ ok: "ok", "no-data": "warn", "not-configured": "muted", error: "bad" }) as Record<string, "ok" | "warn" | "bad" | "muted">)[s] ?? "muted";
const FORMATS = ["pdf", "csv", "json"] as const;

// A download is an ordinary same-origin GET, so the session cookie authenticates it and the server audits it.
function Downloads({ id }: { id: string }) {
  return (
    <span className="row-actions">
      {FORMATS.map((f) => (
        <a key={f} className="btn btn-small" href={`/api/v1/reports/${encodeURIComponent(id)}?format=${f}`} download>
          {f.toUpperCase()}
        </a>
      ))}
    </span>
  );
}

function Detail({ r }: { r: ReportBody }) {
  return (
    <>
      <p className="muted small">
        Window {fmtISO(r.from)} to {fmtISO(r.to)} ({r.timezone}); stored as {utcISO(r.from)} to {utcISO(r.to)}. Generated {fmtISO(r.generated_at)}.
      </p>
      {r.warnings.length > 0 && (
        <div className="notice notice-warn" role="status">
          <strong>Read this first</strong>
          <ul>
            {r.warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </div>
      )}
      <h3>Data coverage</h3>
      <Table label="Data coverage">
        <thead>
          <tr>
            <th>Source</th>
            <th>Status</th>
            <th>Records</th>
            <th>Hours with data</th>
            <th>Note</th>
          </tr>
        </thead>
        <tbody>
          {r.coverage.map((c) => (
            <tr key={c.source}>
              <td>{c.source}</td>
              <td>
                <Badge tone={covTone(c.status)}>{c.status}</Badge>
              </td>
              <td>{c.records}</td>
              <td>{c.hours_in_window ? `${c.hours_with_data ?? 0} of ${c.hours_in_window}` : "—"}</td>
              <td>{c.note}</td>
            </tr>
          ))}
        </tbody>
      </Table>
      {r.sections.map((s) => (
        <section key={s.title}>
          <h3>
            {s.title} <Badge tone={s.basis === "measured" ? "ok" : "info"}>{s.basis}</Badge>
          </h3>
          {s.note && <p className="muted small">{s.note}</p>}
          {s.tables.map((t) =>
            t.rows.length === 0 ? (
              <p key={t.name} className="muted small">
                {t.name}: no records.
              </p>
            ) : (
              <Table key={t.name} label={t.name}>
                <thead>
                  <tr>
                    {t.columns.map((c) => (
                      <th key={c}>{c}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {t.rows.map((row, i) => (
                    <tr key={i}>
                      {row.map((cell, j) => (
                        <td key={j}>{cell}</td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </Table>
            ),
          )}
        </section>
      ))}
    </>
  );
}

export function ReportsPage() {
  const list = useResource("/api/v1/reports", ReportList, 60000);
  const admin = useIsAdmin();
  const [open, setOpen] = useState<string>();
  const [making, setMaking] = useState(false);
  const view = useResource(open ? `/api/v1/reports/${encodeURIComponent(open)}` : null, ReportView, 0);
  return (
    <Page
      title="Reports"
      intro="Built only from values NetShield stored. A source with no data is listed as a gap, never shown as zero. Downloads and generation are recorded in the audit log."
      actions={
        admin ? (
          <button className="btn btn-primary" onClick={() => setMaking(true)}>
            Generate report…
          </button>
        ) : undefined
      }
    >
      <Gate r={list} what="reports">
        {(d) => (
          <Card>
            {d.damaged_files > 0 && (
              <div className="notice notice-warn" role="status">
                {d.damaged_files} stored report file(s) could not be read and are not listed.
              </div>
            )}
            {d.reports.length === 0 ? (
              <Empty>No reports yet. Scheduled reports are built at 07:00 {d.timezone} after each finished day, week and month.</Empty>
            ) : (
              <Table label="Reports">
                <thead>
                  <tr>
                    <th>Report</th>
                    <th>Window ({d.timezone})</th>
                    <th>Generated</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {d.reports.map((x: ReportSummary) => (
                    <tr key={x.id}>
                      <td>
                        <button className="link" onClick={() => setOpen(open === x.id ? undefined : x.id)}>
                          {KIND_LABEL[x.kind] ?? x.title}
                        </button>
                        {x.subject && <div className="muted small mono">{x.subject}</div>}
                        <div className="muted small">
                          {x.scheduled ? "scheduled" : "on demand"}
                          {x.warnings > 0 && ` · ${x.warnings} warning${x.warnings === 1 ? "" : "s"}`}
                        </div>
                      </td>
                      <td title={`${utcISO(x.from)} to ${utcISO(x.to)}`}>
                        {fmtISO(x.from)} → {fmtISO(x.to)}
                      </td>
                      <td title={utcISO(x.generated_at)}>{fmtISO(x.generated_at)}</td>
                      <td>
                        <Downloads id={x.id} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </Card>
        )}
      </Gate>
      {open && (
        <Card title="Report">
          <Gate r={view} what="report">
            {(v) => <Detail r={v.report} />}
          </Gate>
        </Card>
      )}
      {making && list.data && (
        <ActionDialog
          title="Generate a report"
          effect="Reads stored data for the window and saves a report. Nothing is measured now, and nothing is changed on the network. The action is recorded in the audit log."
          fields={[
            { name: "kind", label: "Template", type: "select", required: true, initial: "daily-ops", options: list.data.kinds.map((k) => ({ value: k, label: KIND_LABEL[k] ?? k })) },
            { name: "days", label: "Window: the last … days (1 to 92)", type: "number", required: true, initial: "1" },
            { name: "subject", label: "Incident only: device IP address", type: "text", placeholder: "10.99.1.11" },
          ]}
          submitLabel="Generate"
          onSubmit={async (v) => {
            const days = Number(v.days);
            if (!Number.isInteger(days) || days < 1 || days > 92) throw new ApiError(0, "invalid", "The window must be 1 to 92 whole days.");
            const to = new Date(Date.now() - 60_000);
            const from = new Date(to.getTime() - days * 86_400_000);
            const made = await api.post("/api/v1/reports", { kind: v.kind, from: from.toISOString(), to: to.toISOString(), subject: v.kind === "incident" ? v.subject.trim() : "" }, ReportMade);
            setOpen(made.id);
          }}
          onClose={() => setMaking(false)}
          onDone={() => list.refresh()}
        />
      )}
    </Page>
  );
}
