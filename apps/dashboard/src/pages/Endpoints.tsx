import { useState } from "react";
import { z } from "zod";
import { api } from "../api/client";
import { Devices, EndpointEvents, Endpoints as EndpointsSchema, type Agent } from "../api/schemas";
import { useIsAdmin } from "../auth";
import { ActionDialog, Badge, Card, Empty, Gate, Page, Table } from "../components/ui";
import { agoISO, fmtISO, utcISO } from "../format";
import { useResource } from "../hooks";

const ok = z.object({ ok: z.boolean() });
const healthTone = (h: string) => (({ active: "ok", stale: "warn", disconnected: "bad", "never-connected": "muted", "pending-approval": "info", revoked: "muted" }) as Record<string, "ok" | "warn" | "bad" | "info" | "muted">)[h] ?? "muted";

export function EndpointsPage() {
  const r = useResource("/api/v1/endpoints", EndpointsSchema, 15000);
  const ev = useResource("/api/v1/endpoints/events?limit=100", EndpointEvents, 15000);
  const devs = useResource("/api/v1/devices", Devices, 0);
  const admin = useIsAdmin();
  const [act, setAct] = useState<{ a: Agent; op: "approve" | "revoke" }>();
  const done = () => {
    r.refresh();
    ev.refresh();
  };
  return (
    <Page title="Endpoint agents" intro="Optional agents on computers you own. Nothing from an agent is stored until the device's owner agrees and you record it here.">
      <Gate r={r} what="agents">
        {(d) => (
          <Card>
            {d.agents.length === 0 ? (
              <Empty>No agents have connected. Agents appear here as “pending approval” and are ignored until approved.</Empty>
            ) : (
              <Table label="Endpoint agents">
                <thead>
                  <tr>
                    <th>Agent</th>
                    <th>Status</th>
                    <th>Device</th>
                    <th>Last heard</th>
                    {admin && <th />}
                  </tr>
                </thead>
                <tbody>
                  {d.agents.map((a) => (
                    <tr key={a.id}>
                      <td>
                        <strong>{a.name}</strong>
                        <div className="muted small">
                          #{a.id} · {a.os || "unknown OS"} {a.version}
                        </div>
                      </td>
                      <td>
                        <Badge tone={healthTone(a.health)}>{a.health}</Badge>
                        {a.note && <div className="muted small">consent: {a.note}</div>}
                      </td>
                      <td>
                        {a.device ? (
                          <>
                            {a.device.name}
                            <div className="muted small mono">{a.device.ip}</div>
                          </>
                        ) : (
                          <span className="muted">not mapped</span>
                        )}
                        {a.approved_by && <div className="muted small">approved by {a.approved_by}</div>}
                      </td>
                      <td title={utcISO(a.last_keepalive)}>{agoISO(a.last_keepalive)}</td>
                      {admin && (
                        <td className="row-actions">
                          {a.health === "pending-approval" || a.health === "revoked" ? (
                            <button className="btn btn-small btn-primary" onClick={() => setAct({ a, op: "approve" })}>
                              Approve…
                            </button>
                          ) : (
                            <button className="btn btn-small btn-danger" onClick={() => setAct({ a, op: "revoke" })}>
                              Revoke
                            </button>
                          )}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
            {Object.keys(d.counters).length > 0 && (
              <p className="muted small">
                Handled so far: {Object.entries(d.counters).map(([k, v]) => `${k} ${v}`).join(", ")}.
              </p>
            )}
          </Card>
        )}
      </Gate>
      <Card title="Recent endpoint events">
        <Gate r={ev} what="events">
          {(d) =>
            d.events.length === 0 ? (
              <Empty>No endpoint events are stored.</Empty>
            ) : (
              <Table label="Endpoint events">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Device</th>
                    <th>Event</th>
                  </tr>
                </thead>
                <tbody>
                  {d.events.map((e) => (
                    <tr key={e.id}>
                      <td title={utcISO(e.time)}>{fmtISO(e.time)}</td>
                      <td>{e.device?.name || e.agent_name}</td>
                      <td>
                        {e.description} <Badge tone="muted">level {e.level}</Badge>
                        {e.path && <div className="mono small">{e.path}</div>}
                        {e.sha256 && <div className="mono small muted">sha256 {e.sha256.slice(0, 16)}…</div>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )
          }
        </Gate>
      </Card>
      {act && (
        <ActionDialog
          title={act.op === "approve" ? `Approve agent ${act.a.name}` : `Revoke agent ${act.a.name}`}
          danger={act.op === "revoke"}
          effect={
            act.op === "approve" ? (
              <>
                From now on this agent&apos;s file-integrity and security alerts (no raw log text) are stored and shown. Only do this with the device owner&apos;s agreement; the approval is bound to the agent name{" "}
                <strong>{act.a.name}</strong>.
              </>
            ) : (
              "Storage of this agent's events stops immediately. Existing records are kept."
            )
          }
          fields={
            act.op === "approve"
              ? [
                  {
                    name: "device",
                    label: "Which device is this?",
                    type: "select",
                    required: true,
                    options: [{ value: "", label: "Choose a device…" }, ...(devs.data?.devices ?? []).map((x) => ({ value: x.mac, label: `${x.display_name || x.hostname || x.mac} (${x.ip})` }))],
                  },
                  { name: "note", label: "Consent (who agreed, and how)", type: "textarea", required: true },
                ]
              : [{ name: "reason", label: "Reason", type: "textarea", required: true }]
          }
          submitLabel={act.op === "approve" ? "Approve agent" : "Revoke"}
          onSubmit={async (v) => {
            const p = `/api/v1/endpoints/agents/${act.a.id}/${act.op}`;
            await api.post(p, act.op === "approve" ? { confirm: true, device: v.device, note: v.note.trim() } : { confirm: true, reason: v.reason.trim() }, ok);
          }}
          onClose={() => setAct(undefined)}
          onDone={done}
        />
      )}
    </Page>
  );
}
