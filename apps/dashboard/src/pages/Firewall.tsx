import { useState } from "react";
import { z } from "zod";
import { ActionResult, Firewall as FirewallSchema, FirewallAudit, type Action } from "../api/schemas";
import { api } from "../api/client";
import { useIsAdmin } from "../auth";
import { ActionDialog, Badge, Card, Empty, Gate, Page, Table } from "../components/ui";
import { duration, fmtISO, isSet, utcISO } from "../format";
import { useResource } from "../hooks";

const ok = z.object({ ok: z.boolean() });
const statusTone = (s: string) => (({ active: "bad", pending: "warn", failed: "bad" }) as Record<string, "bad" | "warn">)[s] ?? "muted";
const KIND: Record<string, string> = { ip: "Block address", quarantine: "Quarantine device", domain: "Block domain" };

type Initial = { kind: "quarantine" | "ip" | "domain"; target: string; alert?: number; reason?: string };

// ProposeDialog records a request. Nothing is enforced until an administrator approves it.
export function ProposeDialog({ initial, onClose, onDone }: { initial?: Initial; onClose: () => void; onDone: () => void }) {
  return (
    <ActionDialog
      title="Propose a firewall action"
      effect={
        <>
          This <strong>does not block anything yet</strong>. It records a proposal that an administrator must approve. The gateway, its upstream router, protected hosts and your own session are always refused.
        </>
      }
      fields={[
        { name: "kind", label: "Action", type: "select", initial: initial?.kind ?? "ip", options: Object.entries(KIND).map(([value, label]) => ({ value, label })) },
        { name: "target", label: "Target (address, device address or MAC, or domain)", required: true, initial: initial?.target ?? "" },
        { name: "reason", label: "Reason", type: "textarea", required: true, initial: initial?.reason ?? "" },
        { name: "hours", label: "Expires after (hours, blank for the default)", type: "number" },
      ]}
      submitLabel="Record proposal"
      onSubmit={async (v) => {
        const r = await api.post(
          "/api/v1/firewall/actions",
          { kind: v.kind, target: v.target.trim(), reason: v.reason.trim(), alert: initial?.alert, ttl_seconds: v.hours ? Math.round(Number(v.hours) * 3600) : undefined, confirm: true },
          ActionResult,
        );
        return r.warnings.length ? `Recorded as pending (#${r.action.id}). Note: ${r.warnings.join(" ")}` : undefined;
      }}
      onClose={onClose}
      onDone={onDone}
    />
  );
}

export function Firewall() {
  const r = useResource("/api/v1/firewall", FirewallSchema, 10000);
  const audit = useResource("/api/v1/firewall/audit?limit=50", FirewallAudit, 0);
  const admin = useIsAdmin();
  const [show, setShow] = useState<"open" | "all">("open");
  const [propose, setPropose] = useState(false);
  const [decide, setDecide] = useState<{ a: Action; op: "approve" | "reject" | "lift" }>();
  const done = () => {
    r.refresh();
    audit.refresh();
  };

  return (
    <Page
      title="Firewall"
      intro="Approved blocks and quarantine. NetShield never blocks automatically: every action is proposed, approved by an administrator, time-limited and recorded."
      actions={admin && <button className="btn btn-primary" onClick={() => setPropose(true)}>Propose an action…</button>}
    >
      <Gate r={r} what="firewall">
        {(f) => {
          const rows = f.actions.filter((a) => show === "all" || a.status === "pending" || a.status === "active");
          return (
            <>
              <div className="stats">
                <div className="stat">
                  <div className="stat-value">{f.active}</div>
                  <div className="stat-label">Active</div>
                </div>
                <div className={`stat${f.pending ? " stat-warn" : ""}`}>
                  <div className="stat-value">{f.pending}</div>
                  <div className="stat-label">Awaiting approval</div>
                </div>
                <div className="stat">
                  <div className="stat-value small-value">{f.mode}</div>
                  <div className="stat-label">Mode</div>
                </div>
              </div>
              {f.warning && (
                <div className="notice notice-warn" role="alert">
                  {f.warning}
                </div>
              )}
              <Card
                title="Actions"
                actions={
                  <select aria-label="Which actions" value={show} onChange={(e) => setShow(e.target.value as "open" | "all")}>
                    <option value="open">Pending and active</option>
                    <option value="all">All, including ended</option>
                  </select>
                }
              >
                {rows.length === 0 ? (
                  <Empty>{show === "open" ? "Nothing is pending or active. The gateway is observing only." : "No actions have been recorded."}</Empty>
                ) : (
                  <Table label="Firewall actions">
                    <thead>
                      <tr>
                        <th>#</th>
                        <th>Action</th>
                        <th>Status</th>
                        <th>Reason</th>
                        <th>Expires</th>
                        {admin && <th />}
                      </tr>
                    </thead>
                    <tbody>
                      {rows.map((a) => (
                        <tr key={a.id}>
                          <td>{a.id}</td>
                          <td>
                            {KIND[a.kind] ?? a.kind}
                            <div className="mono small">
                              {a.target}
                              {a.mac && ` (${a.mac})`}
                            </div>
                            {a.source_alert ? <div className="muted small">from alert {a.source_alert}</div> : null}
                          </td>
                          <td>
                            <Badge tone={statusTone(a.status)}>{a.status}</Badge>
                            {a.error && <div className="small">{a.error}</div>}
                            {a.end_reason && <div className="muted small">{a.end_reason}</div>}
                          </td>
                          <td>
                            {a.reason}
                            <div className="muted small">
                              by {a.requested_by}
                              {a.approved_by && `, approved by ${a.approved_by}`}
                            </div>
                          </td>
                          <td title={utcISO(a.expires_at)}>{isSet(a.expires_at) ? fmtISO(a.expires_at) : a.status === "pending" ? `${duration(a.ttl_seconds)} once approved` : "—"}</td>
                          {admin && (
                            <td className="row-actions">
                              {a.status === "pending" && (
                                <>
                                  <button className="btn btn-small btn-primary" onClick={() => setDecide({ a, op: "approve" })}>
                                    Approve
                                  </button>
                                  <button className="btn btn-small" onClick={() => setDecide({ a, op: "reject" })}>
                                    Reject
                                  </button>
                                </>
                              )}
                              {a.status === "active" && (
                                <button className="btn btn-small btn-danger" onClick={() => setDecide({ a, op: "lift" })}>
                                  Lift
                                </button>
                              )}
                            </td>
                          )}
                        </tr>
                      ))}
                    </tbody>
                  </Table>
                )}
              </Card>
              <Card title="Protected from blocking">
                <p className="small muted">These are never blocked, whatever is requested.</p>
                <p className="mono small">{f.protected.join("  ·  ") || "—"}</p>
                <p className="small muted">Quarantine acts on traffic that crosses the gateway. Devices talking to each other on the same Wi-Fi are not covered until access-point isolation is configured.</p>
              </Card>
              <Card title="History">
                <Gate r={audit} what="history">
                  {(a) =>
                    a.entries.length === 0 ? (
                      <Empty>No firewall activity recorded.</Empty>
                    ) : (
                      <Table label="Firewall audit trail">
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
                              <td>{e.actor}</td>
                              <td>
                                {e.event}
                                {e.action_id ? ` #${e.action_id}` : ""}
                              </td>
                              <td className="small">{e.detail}</td>
                            </tr>
                          ))}
                        </tbody>
                      </Table>
                    )
                  }
                </Gate>
              </Card>
            </>
          );
        }}
      </Gate>

      {propose && <ProposeDialog onClose={() => setPropose(false)} onDone={done} />}
      {decide && (
        <ActionDialog
          title={`${{ approve: "Approve", reject: "Reject", lift: "Lift" }[decide.op]} action #${decide.a.id}`}
          danger={decide.op !== "reject"}
          effect={
            decide.op === "approve" ? (
              <>
                This <strong>changes the live firewall</strong>: {KIND[decide.a.kind]?.toLowerCase()} <span className="mono">{decide.a.target}</span> for {duration(decide.a.ttl_seconds)}. It is recorded with your name and can be lifted at any time.
              </>
            ) : decide.op === "lift" ? (
              <>
                This ends the active action now and restores normal access for <span className="mono">{decide.a.target}</span>.
              </>
            ) : (
              "The proposal is closed without any change to the network."
            )
          }
          fields={decide.op === "approve" ? [] : [{ name: "reason", label: "Reason", type: "textarea", required: true }]}
          submitLabel={{ approve: "Approve and enforce", reject: "Reject", lift: "Lift now" }[decide.op]}
          onSubmit={async (v) => {
            const p = `/api/v1/firewall/actions/${decide.a.id}/${decide.op}`;
            if (decide.op === "approve") {
              const res = await api.post(p, { confirm: true }, ActionResult);
              return res.warnings.length ? `Approved. Note: ${res.warnings.join(" ")}` : undefined;
            }
            await api.post(p, { confirm: true, reason: v.reason.trim() }, ok);
            return undefined;
          }}
          onClose={() => setDecide(undefined)}
          onDone={done}
        />
      )}
    </Page>
  );
}
