import { useState } from "react";
import { Dns as DnsSchema, DnsQueries } from "../api/schemas";
import { Badge, Card, Empty, Gate, Page, Table } from "../components/ui";
import { duration, fmtISO, fmtUnix, isSet, utcUnix } from "../format";
import { useResource } from "../hooks";

export function DnsPage() {
  const r = useResource("/api/v1/dns", DnsSchema, 15000);
  const [decision, setDecision] = useState("");
  const q = useResource(`/api/v1/dns/queries?limit=200${decision ? `&decision=${encodeURIComponent(decision)}` : ""}`, DnsQueries, 15000);
  return (
    <Page title="DNS protection" intro="The home resolver blocks known-bad and unwanted domains. Feed data is only as fresh as its last update.">
      <Gate r={r} what="DNS protection">
        {(d) => (
          <>
            <Card title="Resolver">
              <p>
                <Badge tone={d.running && d.healthy ? "ok" : d.running ? "warn" : "bad"}>{d.running ? (d.healthy ? "healthy" : "unhealthy") : "stopped"}</Badge>{" "}
                <span className="muted small">configuration version {d.config_version}</span>
              </p>
              {d.error && <div className="notice notice-bad">{d.error}</div>}
              {d.stale_feeds > 0 && <div className="notice notice-warn">{d.stale_feeds} feed(s) are not fresh. Blocking continues with the last good data.</div>}
              <p className="small muted">
                Of the {d.recent_queries} most recent queries, {d.recent_blocked} were not simply allowed.
              </p>
            </Card>
            <Card title="Blocklist feeds">
              {d.feeds.length === 0 ? (
                <Empty>No feeds are configured.</Empty>
              ) : (
                <Table label="Feeds">
                  <thead>
                    <tr>
                      <th>Feed</th>
                      <th>Category</th>
                      <th>State</th>
                      <th>Entries</th>
                      <th>Age</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.feeds.map((f) => (
                      <tr key={f.name}>
                        <td>{f.name}</td>
                        <td>{f.category}</td>
                        <td>
                          <Badge tone={f.state === "fresh" ? "ok" : f.state === "stale" ? "warn" : "bad"}>{f.state}</Badge>
                          {f.detail && <div className="muted small">{f.detail}</div>}
                        </td>
                        <td>{f.count.toLocaleString()}</td>
                        <td>{f.state === "missing" ? "—" : duration(f.age_seconds)}</td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )}
            </Card>
            <Card title="Exceptions and manual rules">
              {d.rules.length === 0 ? (
                <Empty>No manual rules are active.</Empty>
              ) : (
                <Table label="Rules">
                  <thead>
                    <tr>
                      <th>Rule</th>
                      <th>Scope</th>
                      <th>Reason</th>
                      <th>Expires</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.rules.map((x) => (
                      <tr key={x.id}>
                        <td>
                          <Badge tone={x.kind === "deny" ? "bad" : "ok"}>{x.kind}</Badge> <span className="mono">{x.domain}</span>
                        </td>
                        <td>{x.device_ip || "all devices"}</td>
                        <td>{x.reason || "—"}</td>
                        <td>{isSet(x.expires_at) ? fmtISO(x.expires_at) : "never"}</td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )}
              {d.false_positives.length > 0 && (
                <>
                  <h3>False-positive reports</h3>
                  <ul>
                    {d.false_positives.map((f) => (
                      <li key={f.id}>
                        <span className="mono">{f.domain}</span> — {f.status} {f.note && `(${f.note})`}
                      </li>
                    ))}
                  </ul>
                </>
              )}
              <p className="muted small">Changes to rules are made with the command-line tool and applied with a confirm-or-roll-back step; this screen shows them.</p>
            </Card>
          </>
        )}
      </Gate>
      <Card
        title="Recent queries"
        actions={
          <select aria-label="Decision" value={decision} onChange={(e) => setDecision(e.target.value)}>
            <option value="">All decisions</option>
            <option value="blocked">Blocked</option>
            <option value="allowed">Allowed</option>
          </select>
        }
      >
        <Gate r={q} what="queries">
          {(d) =>
            d.queries.length === 0 ? (
              <Empty>No queries recorded.</Empty>
            ) : (
              <Table label="Recent DNS queries">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Device</th>
                    <th>Name</th>
                    <th>Decision</th>
                  </tr>
                </thead>
                <tbody>
                  {d.queries.map((x, i) => (
                    <tr key={i}>
                      <td title={utcUnix(x.ts)}>{fmtUnix(x.ts)}</td>
                      <td>{x.device_name || x.client_ip}</td>
                      <td className="mono">
                        {x.qname} <span className="muted">{x.qtype}</span>
                      </td>
                      <td>
                        <Badge tone={x.decision.startsWith("allow") ? "ok" : "bad"}>{x.decision}</Badge>
                        {x.reason && <div className="muted small">{x.reason}</div>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )
          }
        </Gate>
      </Card>
    </Page>
  );
}
