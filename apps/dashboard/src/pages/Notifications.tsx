import { useState } from "react";
import { z } from "zod";
import { api } from "../api/client";
import { Notifications } from "../api/schemas";
import { useIsAdmin } from "../auth";
import { ActionDialog, Badge, Card, Empty, Gate, Page, Table, levelTone } from "../components/ui";
import { fmtUnix, utcUnix } from "../format";
import { useResource } from "../hooks";

const ok = z.object({ ok: z.boolean() });
const statusTone = (s: string) =>
  (({ sent: "ok", "held-digest-sent": "ok", failed: "bad", held: "warn", "suppressed-cooldown": "muted", "suppressed-rate": "warn", "below-threshold": "muted", disabled: "muted" }) as Record<string, "ok" | "warn" | "bad" | "muted">)[s] ?? "muted";
const STATUS_TEXT: Record<string, string> = {
  sent: "pushed",
  "held-digest-sent": "held, then sent in a digest",
  failed: "push failed",
  held: "held for quiet hours",
  "suppressed-cooldown": "not pushed: cool-down",
  "suppressed-rate": "not pushed: hourly limit",
  "below-threshold": "below the push level",
  disabled: "pushing is off",
};

export function NotificationsPage() {
  const r = useResource("/api/v1/notifications", Notifications, 30000);
  const admin = useIsAdmin();
  const [testing, setTesting] = useState(false);
  return (
    <Page
      title="Notifications"
      intro="Alerts are recorded here whether or not they are pushed. A push says only the severity and links to this dashboard; it never names a device, address, domain or file."
      actions={
        admin && r.data?.enabled ? (
          <button className="btn" onClick={() => setTesting(true)}>
            Send a test push…
          </button>
        ) : undefined
      }
    >
      <Gate r={r} what="notifications">
        {(d) => (
          <>
            {!d.enabled && (
              <div className="notice notice-info" role="status">
                Pushing is switched off in the notification configuration. Alerts are still listed below.
              </div>
            )}
            <Card title="Settings (set in the configuration file)">
              <p className="small">
                Pushed at <strong>{d.settings.min_level}</strong> and above. Quiet hours {d.settings.quiet_start}–{d.settings.quiet_end} ({d.settings.timezone}); critical alerts{" "}
                {d.settings.critical_bypass_quiet ? "are still pushed" : "are held too"}. One push per alert group every {d.settings.cooldown_minutes} minutes, at most {d.settings.max_per_hour} an hour.
                {d.settings.server && (
                  <>
                    {" "}
                    Server <span className="mono">{d.settings.server}</span>, {d.settings.token_configured ? "with an access token" : "no access token"}.
                  </>
                )}
              </p>
              {Object.keys(d.counts).length > 0 && (
                <p className="muted small">{Object.entries(d.counts).map(([k, v]) => `${STATUS_TEXT[k] ?? k}: ${v}`).join(" · ")}</p>
              )}
            </Card>
            <Card title="Alert inbox">
              {d.inbox.length === 0 ? (
                <Empty>No alerts yet. High findings and firewall actions that need you appear here.</Empty>
              ) : (
                <Table label="Alert inbox">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Severity</th>
                      <th>Alert</th>
                      <th>Delivery</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.inbox.map((e) => (
                      <tr key={e.id}>
                        <td title={utcUnix(e.ts)}>{fmtUnix(e.ts)}</td>
                        <td>
                          <Badge tone={levelTone(e.severity)}>{e.severity}</Badge>
                        </td>
                        <td>
                          {e.title}
                          <div className="muted small">{e.source}</div>
                        </td>
                        <td>
                          <Badge tone={statusTone(e.status)}>{STATUS_TEXT[e.status] ?? e.status}</Badge>
                          {e.error && <div className="small">{e.error}</div>}
                          {e.attempts > 1 && <div className="muted small">{e.attempts} attempts</div>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )}
            </Card>
          </>
        )}
      </Gate>
      {testing && (
        <ActionDialog
          title="Send a test push"
          effect="Sends one test message through the configured ntfy server so you can check that your phone receives it. The action is recorded in the audit log."
          fields={[]}
          submitLabel="Send test"
          onSubmit={async () => {
            await api.post("/api/v1/notifications/test", { confirm: true }, ok);
            return "The test push was accepted by the server. Check your phone.";
          }}
          onClose={() => setTesting(false)}
          onDone={() => r.refresh()}
        />
      )}
    </Page>
  );
}
