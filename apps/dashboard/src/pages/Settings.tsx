import { Audit, Settings as SettingsSchema } from "../api/schemas";
import { useIsAdmin } from "../auth";
import { Badge, Card, Empty, Gate, Page, Table } from "../components/ui";
import { bytes, duration, fmtISO, utcISO } from "../format";
import { useResource } from "../hooks";

export function SettingsPage() {
  const r = useResource("/api/v1/settings", SettingsSchema, 30000);
  const admin = useIsAdmin();
  const audit = useResource(admin ? "/api/v1/audit?limit=200" : null, Audit, 30000);
  return (
    <Page title="Settings" intro="Server health, sign-in policy and the record of what administrators have done.">
      <Gate r={r} what="settings">
        {(s) => (
          <>
            <Card title="Server">
              <dl className="kv">
                <dt>NetShield version</dt>
                <dd>{s.version}</dd>
                <dt>Running for</dt>
                <dd title={utcISO(s.server.started)}>{duration(s.server.uptime_seconds)}</dd>
                {s.server.disk_total_bytes !== undefined && s.server.disk_free_bytes !== undefined && (
                  <>
                    <dt>Disk for NetShield data</dt>
                    <dd>
                      {bytes(s.server.disk_free_bytes)} free of {bytes(s.server.disk_total_bytes)}
                    </dd>
                  </>
                )}
              </dl>
              <p className="muted small">Backup status, disk space and configuration checks are on the Overview page. Upgrades and rollback run on the server with deploy/install/upgrade.sh.</p>
            </Card>
            <Card title="Sign-in policy">
              <dl className="kv">
                <dt>Passwords</dt>
                <dd>
                  {s.authentication.password_hash}, at least {s.authentication.min_password_length} characters
                </dd>
                <dt>Second factor</dt>
                <dd>{s.authentication.totp_required ? "authenticator code required for every sign-in" : "off"}</dd>
                <dt>Sessions</dt>
                <dd>
                  end after {s.authentication.session_idle_minutes} min idle or {s.authentication.session_max_hours} h in total
                </dd>
                <dt>Lock-out</dt>
                <dd>
                  {s.authentication.lockout_minutes} min after {s.authentication.lockout_after_failures} wrong attempts
                </dd>
                <dt>You</dt>
                <dd>
                  {s.you.user} <Badge tone="muted">{s.you.role}</Badge>
                </dd>
              </dl>
            </Card>
            {admin && s.users && (
              <Card title="Accounts">
                <Table label="Accounts">
                  <thead>
                    <tr>
                      <th>Account</th>
                      <th>Role</th>
                      <th>State</th>
                      <th>Last sign-in</th>
                    </tr>
                  </thead>
                  <tbody>
                    {s.users.map((u) => (
                      <tr key={u.name}>
                        <td>{u.name}</td>
                        <td>{u.role}</td>
                        <td>
                          <Badge tone={!u.enabled ? "muted" : u.locked ? "warn" : "ok"}>{!u.enabled ? "disabled" : u.locked ? "locked" : "enabled"}</Badge>
                        </td>
                        <td>{u.last_login ? fmtISO(u.last_login) : "never"}</td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
                <p className="muted small">Accounts, passwords and authenticator codes are managed on the server with <span className="mono">netshieldd user</span>.</p>
              </Card>
            )}
          </>
        )}
      </Gate>
      {admin && (
        <Card title="Dashboard audit log">
          <Gate r={audit} what="audit log">
            {(a) =>
              a.entries.length === 0 ? (
                <Empty>Nothing recorded yet.</Empty>
              ) : (
                <Table label="Dashboard audit log">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Who</th>
                      <th>Event</th>
                      <th>Detail</th>
                    </tr>
                  </thead>
                  <tbody>
                    {a.entries.map((e) => (
                      <tr key={e.id}>
                        <td title={utcISO(e.time)}>{fmtISO(e.time)}</td>
                        <td>
                          {e.user || "—"}
                          <div className="muted small mono">{e.ip}</div>
                        </td>
                        <td>{e.event}</td>
                        <td className="mono small">{e.detail ? JSON.stringify(e.detail) : ""}</td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )
            }
          </Gate>
        </Card>
      )}
    </Page>
  );
}
