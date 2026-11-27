import { useState } from "react";
import { Alerts, Findings, Sensor, type Alert, type Finding } from "../api/schemas";
import { useIsAdmin } from "../auth";
import { Badge, Card, Empty, ErrorBox, Gate, levelTone, Page, Table } from "../components/ui";
import { fmtUnix, utcUnix } from "../format";
import { useResource } from "../hooks";
import { Link } from "../router";
import { ProposeDialog } from "./Firewall";

type Tab = "findings" | "alerts";

export function Security() {
  const [tab, setTab] = useState<Tab>("findings");
  const [level, setLevel] = useState("");
  const [suppressed, setSuppressed] = useState(false);
  const q = `?limit=300${level ? `&level=${level}` : ""}`;
  const alerts = useResource(tab === "alerts" ? `/api/v1/security/alerts${q}${suppressed ? "&suppressed=1" : ""}` : null, Alerts, 15000);
  const findings = useResource(tab === "findings" ? `/api/v1/security/findings${q}` : null, Findings, 15000);
  const sensor = useResource("/api/v1/security/sensor", Sensor, 30000);
  const admin = useIsAdmin();
  const [propose, setPropose] = useState<{ kind: "quarantine" | "ip"; target: string; alert: number; reason: string }>();

  return (
    <Page title="Security" intro="Alerts from the passive sensor and the explained scores built on them. An alert is an indicator, not proof of compromise.">
      <Card title="Sensor">
        {sensor.loading ? (
          <p className="loading">Checking the sensor…</p>
        ) : sensor.error && !sensor.data ? (
          <ErrorBox error={sensor.error} />
        ) : sensor.data ? (
          <>
            <p>
              <Badge tone={sensor.data.running && sensor.data.healthy ? "ok" : "bad"}>{sensor.data.running ? (sensor.data.healthy ? "running" : "unhealthy") : "stopped"}</Badge> {sensor.data.engine}{" "}
              <span className="muted small">
                kernel drops {sensor.data.kernel_drop_pct.toFixed(2)}%, ingest lag {sensor.data.ingest_lag_bytes} bytes. The sensor only watches; it never blocks.
              </span>
            </p>
            {sensor.data.error && <div className="notice notice-warn">{sensor.data.error}</div>}
            {sensor.data.rules.some((r) => r.state !== "fresh") && <div className="notice notice-warn">Some rule sources are not fresh: the sensor is using the last validated rules.</div>}
          </>
        ) : null}
      </Card>

      <div className="tabs" role="tablist">
        {(["findings", "alerts"] as Tab[]).map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} className={tab === t ? "tab active" : "tab"} onClick={() => setTab(t)}>
            {t === "findings" ? "Scored findings" : "Raw alerts"}
          </button>
        ))}
        <span className="tabs-gap" />
        <select aria-label="Severity" value={level} onChange={(e) => setLevel(e.target.value)}>
          <option value="">All severities</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        {tab === "alerts" && (
          <label className="check">
            <input type="checkbox" checked={suppressed} onChange={(e) => setSuppressed(e.target.checked)} /> Show suppressed
          </label>
        )}
      </div>

      {tab === "findings" ? (
        <Gate r={findings} what="findings">
          {(d) =>
            d.findings.length === 0 ? (
              <Card>
                <Empty>No findings{level ? ` at ${level} severity` : ""}. Correlation scores alerts after they are ingested.</Empty>
              </Card>
            ) : (
              <>
                <p className="muted small">{d.note}</p>
                {d.findings.map((f) => (
                  <FindingCard key={f.alert_id} f={f} admin={admin} onPropose={setPropose} />
                ))}
              </>
            )
          }
        </Gate>
      ) : (
        <Gate r={alerts} what="alerts">
          {(d) => (
            <Card>
              {d.alerts.length === 0 ? (
                <Empty>No alerts{level ? ` at ${level} severity` : ""} recorded.</Empty>
              ) : (
                <Table label="Alerts">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Severity</th>
                      <th>Signature</th>
                      <th>Device</th>
                      <th>Flow</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.alerts.map((a) => (
                      <AlertRow key={a.id} a={a} />
                    ))}
                  </tbody>
                </Table>
              )}
            </Card>
          )}
        </Gate>
      )}
      {propose && <ProposeDialog initial={propose} onClose={() => setPropose(undefined)} onDone={() => {}} />}
    </Page>
  );
}

function AlertRow({ a }: { a: Alert }) {
  return (
    <tr className={a.suppressed ? "dim" : ""}>
      <td title={utcUnix(a.last_time)}>
        {fmtUnix(a.last_time)}
        {a.count > 1 && <div className="muted small">{a.count} times</div>}
      </td>
      <td>
        <Badge tone={levelTone(a.level)}>{a.level}</Badge>
      </td>
      <td>
        {a.signature}
        <div className="muted small">
          {a.category} · sid {a.sid} · {a.action}
        </div>
        {a.suppressed && <div className="small">suppressed: {a.suppress_reason}</div>}
      </td>
      <td>{a.device_name || a.device_ip || "—"}</td>
      <td className="mono small">
        {a.src_ip}:{a.src_port} → {a.dst_ip}:{a.dst_port} {a.proto}
      </td>
    </tr>
  );
}

function FindingCard({ f, admin, onPropose }: { f: Finding; admin: boolean; onPropose: (p: { kind: "quarantine" | "ip"; target: string; alert: number; reason: string }) => void }) {
  return (
    <Card>
      <div className="finding-head">
        <div>
          <Badge tone={levelTone(f.level)}>{f.level}</Badge> <strong>score {f.score}</strong> · <Badge tone={f.confidence === "corroborated" ? "warn" : "muted"}>{f.confidence}</Badge>
          <h3>{f.signature}</h3>
          <p className="muted small" title={utcUnix(f.last_ts)}>
            {f.device_name || f.device_ip || "unknown device"} · {fmtUnix(f.last_ts)} · attribution: {f.attribution} · alert {f.alert_id}
          </p>
        </div>
        {admin && f.device_ip && (
          <button className="btn btn-small" onClick={() => onPropose({ kind: "quarantine", target: f.device_ip!, alert: f.alert_id, reason: `Finding ${f.alert_id}: ${f.signature}` })}>
            Propose quarantine…
          </button>
        )}
      </div>
      <details className="detail" open={f.reasons.length <= 4}>
        <summary>Why this score ({f.reasons.length} reasons)</summary>
        <Table label="Score reasons">
          <thead>
            <tr>
              <th>Points</th>
              <th>Rule</th>
              <th>What was seen</th>
            </tr>
          </thead>
          <tbody>
            {f.reasons.map((r, i) => (
              <tr key={i}>
                <td>{r.points > 0 ? `+${r.points}` : r.points}</td>
                <td className="mono small">{r.rule}</td>
                <td>{r.detail}</td>
              </tr>
            ))}
          </tbody>
        </Table>
        {f.evidence.length > 0 && (
          <ul className="small">
            {f.evidence.map((e, i) => (
              <li key={i}>
                <span className="muted">{e.source}</span> {e.summary}
              </li>
            ))}
          </ul>
        )}
      </details>
      <p className="small muted">
        Acting on this is your decision: see <Link to="/firewall">Firewall</Link> for the approval step.
      </p>
    </Card>
  );
}
