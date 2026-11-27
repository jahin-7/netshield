import { Overview as OverviewSchema, type Protection } from "../api/schemas";
import { Badge, Card, Empty, Gate, Page, Stat } from "../components/ui";
import { agoISO, fmtISO } from "../format";
import { useResource } from "../hooks";
import { Link } from "../router";

const tone = (s: Protection["state"]) => ({ ok: "ok", degraded: "warn", off: "muted", unknown: "muted" }[s] as "ok" | "warn" | "muted");
const label = (s: Protection["state"]) => ({ ok: "Working", degraded: "Needs attention", off: "Off", unknown: "Unknown" })[s];

export function Overview() {
  const r = useResource("/api/v1/overview", OverviewSchema, 10000);
  return (
    <Page title="Overview" intro="What your network is doing right now, from the records NetShield has stored.">
      <Gate r={r} what="overview">
        {(o) => {
          const alerts = o.alerts_24h.total ?? 0;
          const high = (o.alerts_24h.high ?? 0) + (o.findings.high ?? 0);
          return (
            <>
              <div className="stats">
                <Stat label="Devices online" value={`${o.devices.online ?? 0} / ${o.devices.total ?? 0}`} hint="seen in the last 15 minutes" />
                <Stat label="Alerts, last 24 h" value={alerts} tone={high > 0 ? "bad" : alerts > 0 ? "warn" : "ok"} hint={alerts ? `${o.alerts_24h.high ?? 0} high, ${o.alerts_24h.medium ?? 0} medium` : "none recorded"} />
                <Stat label="Scored findings" value={o.findings.total ?? 0} hint="alerts with an explained score" />
                <Stat label="Awaiting your approval" value={o.firewall.pending ?? 0} tone={(o.firewall.pending ?? 0) > 0 ? "warn" : undefined} hint="firewall proposals" />
                <Stat label="Active blocks" value={o.firewall.active ?? 0} hint="approved by an administrator" />
                <Stat label="Endpoint agents" value={o.agents.total ?? 0} hint={o.agents.total ? `${o.agents.active ?? 0} active` : "none enrolled"} />
              </div>

              <Card title="Protection status">
                {o.protection.length === 0 ? (
                  <Empty>No protective services are configured on this server.</Empty>
                ) : (
                  <ul className="protection">
                    {o.protection.map((p) => (
                      <li key={p.name}>
                        <div>
                          <strong>{p.name}</strong>
                          {p.detail && <div className="muted small">{p.detail}</div>}
                        </div>
                        <Badge tone={tone(p.state)}>{label(p.state)}</Badge>
                      </li>
                    ))}
                  </ul>
                )}
              </Card>

              <Card title="Network health checks">
                {o.last_diagnostics ? (
                  <p>
                    Last diagnostics run <strong title={fmtISO(o.last_diagnostics)}>{agoISO(o.last_diagnostics)}</strong>:{" "}
                    {o.open_diagnoses === 0 ? "no problems found." : `${o.open_diagnoses} finding(s). `}
                    <Link to="/bandwidth">See bandwidth and diagnostics</Link>
                  </p>
                ) : (
                  <Empty>No diagnostics have been run yet.</Empty>
                )}
              </Card>

              {o.notes.length > 0 && (
                <div className="notice notice-warn" role="status">
                  <strong>Some figures could not be read:</strong>
                  <ul>
                    {o.notes.map((n) => (
                      <li key={n}>{n}</li>
                    ))}
                  </ul>
                </div>
              )}
              <p className="muted small">As of {fmtISO(o.as_of)}. Missing sections mean the data was not available, not that the value is zero.</p>
            </>
          );
        }}
      </Gate>
    </Page>
  );
}
