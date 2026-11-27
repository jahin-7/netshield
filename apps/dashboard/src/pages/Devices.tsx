import { useMemo, useState } from "react";
import { Bandwidth, Devices as DevicesSchema, Findings, type Device } from "../api/schemas";
import { api } from "../api/client";
import { z } from "zod";
import { useIsAdmin } from "../auth";
import { ActionDialog, Badge, Card, Empty, Gate, Page, Table } from "../components/ui";
import { agoUnix, fmtUnix, kbit, utcUnix } from "../format";
import { useResource } from "../hooks";
import { Link } from "../router";

const ok = z.object({ ok: z.boolean() });
const GROUPS = ["family", "room", "student", "guest", "work", "iot", "unassigned"];

export function Devices() {
  const r = useResource("/api/v1/devices", DevicesSchema, 15000);
  const findings = useResource("/api/v1/security/findings?limit=500", Findings, 60000);
  const bw = useResource("/api/v1/bandwidth", Bandwidth, 0);
  const admin = useIsAdmin();
  const [q, setQ] = useState("");
  const [group, setGroup] = useState("");
  const [edit, setEdit] = useState<{ d: Device; what: "name" | "group" }>();

  const risk = useMemo(() => {
    const m = new Map<string, number>();
    for (const f of findings.data?.findings ?? []) if (f.device_ip) m.set(f.device_ip, Math.max(m.get(f.device_ip) ?? 0, f.score));
    return m;
  }, [findings.data]);
  const limits = useMemo(() => new Map((bw.data?.device_limits ?? []).map((l) => [l.ip, l])), [bw.data]);

  return (
    <Page title="Devices" intro="Every device the gateway has seen. Names and groups are set by you.">
      <Gate r={r} what="devices">
        {(d) => {
          const now = Date.now();
          const list = d.devices.filter(
            (x) => (!group || x.group === group) && `${x.display_name} ${x.hostname} ${x.ip} ${x.mac}`.toLowerCase().includes(q.toLowerCase()),
          );
          return (
            <Card
              actions={
                <>
                  <input className="search" type="search" aria-label="Search devices" placeholder="Search name, IP or MAC" value={q} onChange={(e) => setQ(e.target.value)} />
                  <select aria-label="Filter by group" value={group} onChange={(e) => setGroup(e.target.value)}>
                    <option value="">All groups</option>
                    {GROUPS.map((g) => (
                      <option key={g}>{g}</option>
                    ))}
                  </select>
                </>
              }
            >
              {d.devices.length === 0 ? (
                <Empty>No devices have been seen yet. They appear once the gateway sees traffic or DHCP leases.</Empty>
              ) : list.length === 0 ? (
                <Empty>No device matches the filter.</Empty>
              ) : (
                <Table label="Devices">
                  <thead>
                    <tr>
                      <th>Device</th>
                      <th>Group</th>
                      <th>Address</th>
                      <th>Risk</th>
                      <th>Policy</th>
                      <th>Last seen</th>
                      {admin && <th />}
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((x) => {
                      const online = now - x.last_seen * 1000 <= d.online_window_minutes * 60000;
                      const score = risk.get(x.ip);
                      const lim = limits.get(x.ip);
                      return (
                        <tr key={x.mac}>
                          <td>
                            <strong>{x.display_name || x.hostname || "Unnamed device"}</strong>
                            <div className="muted small mono">{x.mac}</div>
                          </td>
                          <td>
                            <Badge tone="muted">{x.group}</Badge>
                          </td>
                          <td className="mono">{x.ip}</td>
                          <td>
                            {findings.data === undefined ? (
                              <span className="muted">—</span>
                            ) : score === undefined ? (
                              <span className="muted">no findings</span>
                            ) : (
                              <Link to="/security">score {score}</Link>
                            )}
                          </td>
                          <td className="small">{lim ? `${lim.priority ?? "default"}${lim.cap_down_kbit ? `, cap ${kbit(lim.cap_down_kbit)}` : ""}` : <span className="muted">default fair share</span>}</td>
                          <td title={utcUnix(x.last_seen)}>
                            <Badge tone={online ? "ok" : "muted"}>{online ? "online" : "offline"}</Badge>
                            <div className="muted small" title={fmtUnix(x.last_seen)}>
                              {agoUnix(x.last_seen, now)}
                            </div>
                          </td>
                          {admin && (
                            <td className="row-actions">
                              <button className="btn btn-small" onClick={() => setEdit({ d: x, what: "name" })}>
                                Rename
                              </button>
                              <button className="btn btn-small" onClick={() => setEdit({ d: x, what: "group" })}>
                                Group
                              </button>
                            </td>
                          )}
                        </tr>
                      );
                    })}
                  </tbody>
                </Table>
              )}
              <p className="muted small">
                Per-device traffic totals are not recorded yet, so they are not shown. Risk is the highest correlated finding score for the device.
              </p>
            </Card>
          );
        }}
      </Gate>
      {edit && (
        <ActionDialog
          title={edit.what === "name" ? "Rename device" : "Change group"}
          effect={edit.what === "name" ? "Changes the display name only." : "Moves the device to another group. Group-based bandwidth priority applies to it afterwards."}
          fields={
            edit.what === "name"
              ? [{ name: "name", label: "Name", required: true, initial: edit.d.display_name }]
              : [{ name: "group", label: "Group", type: "select", initial: edit.d.group, options: GROUPS.map((g) => ({ value: g, label: g })) }]
          }
          submitLabel="Save"
          onSubmit={async (v) => {
            await api.post(`/api/v1/devices/${edit.d.mac}/${edit.what}`, edit.what === "name" ? { name: v.name } : { group: v.group }, ok);
          }}
          onClose={() => setEdit(undefined)}
          onDone={r.refresh}
        />
      )}
    </Page>
  );
}
