import { Remote } from "../api/schemas";
import { Badge, Card, Empty, Gate, Page, Table } from "../components/ui";
import { agoISO, fmtISO, isSet, utcISO } from "../format";
import { useResource } from "../hooks";

const tone = (s: string) => (({ ok: "ok", warn: "warn", bad: "bad", unknown: "muted" }) as Record<string, "ok" | "warn" | "bad" | "muted">)[s] ?? "muted";
const EVENT: Record<string, string> = { login: "signed in", "login-failed": "failed sign-in", "login-refused": "sign-in refused", "account-locked": "account locked", "remote-access": "remote device", logout: "signed out" };

export function RemotePage() {
  const r = useResource("/api/v1/remote", Remote, 30000);
  return (
    <Page title="Remote access" intro="This dashboard is reachable only over your private Tailscale network, plus its own sign-in with a one-time code. There is no public address and no port forwarding. Administrators only.">
      <Gate r={r} what="remote access">
        {(d) => (
          <>
            {!d.available && (
              <div className="notice notice-warn" role="status">
                {d.reason}
              </div>
            )}
            <Card title="Safety checks">
              <Table label="Remote access checks">
                <tbody>
                  {d.checks.map((c) => (
                    <tr key={c.name}>
                      <td>
                        <Badge tone={tone(c.state)}>{c.state}</Badge>
                      </td>
                      <td>
                        <strong>{c.name}</strong>
                        <div className="muted small">{c.detail}</div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            </Card>
            {d.available && (
              <Card title="Devices on the tailnet">
                {d.self && (
                  <p className="small">
                    This server: <strong>{d.self.name}</strong> <span className="mono">{d.self.ips.join(", ")}</span> {d.self.tags.map((t) => <Badge key={t} tone="info">{t}</Badge>)}
                  </p>
                )}
                {d.peers.length === 0 ? (
                  <Empty>No other devices are visible to this server. That is expected when the access policy only lets your devices connect in, not the server out.</Empty>
                ) : (
                  <Table label="Tailnet devices">
                    <thead>
                      <tr>
                        <th>Device</th>
                        <th>Status</th>
                        <th>Last seen</th>
                      </tr>
                    </thead>
                    <tbody>
                      {d.peers.map((p) => (
                        <tr key={p.name + p.ips.join()}>
                          <td>
                            {p.name}
                            <div className="muted small">{p.os}</div>
                          </td>
                          <td>
                            <Badge tone={p.online ? "ok" : "muted"}>{p.online ? "online" : "offline"}</Badge>
                          </td>
                          <td title={utcISO(p.last_seen)}>{isSet(p.last_seen) ? agoISO(p.last_seen) : "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </Table>
                )}
              </Card>
            )}
            <Card title="Sign-in activity">
              {d.access.length === 0 ? (
                <Empty>No sign-ins are recorded yet.</Empty>
              ) : (
                <Table label="Sign-in activity">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Account</th>
                      <th>Event</th>
                      <th>From</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.access.map((a, i) => (
                      <tr key={i}>
                        <td title={utcISO(a.ts)}>{fmtISO(a.ts)}</td>
                        <td>{a.user || "—"}</td>
                        <td>{EVENT[a.event] ?? a.event}</td>
                        <td>
                          <span className="mono">{a.ip}</span>
                          {a.tailnet_user && <div className="muted small">tailnet login {a.tailnet_user}</div>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )}
              <p className="muted small">To remove a device, delete it in the Tailscale admin console; to remove a person, disable their account in Settings.</p>
            </Card>
          </>
        )}
      </Gate>
    </Page>
  );
}
