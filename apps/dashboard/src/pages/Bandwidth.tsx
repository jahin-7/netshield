import { Bandwidth as BandwidthSchema } from "../api/schemas";
import { Badge, Card, Empty, Gate, Page, Sparkline, Table } from "../components/ui";
import { bytes, fmtISO, kbit } from "../format";
import { useResource } from "../hooks";

export function BandwidthPage() {
  const r = useResource("/api/v1/bandwidth", BandwidthSchema, 15000);
  return (
    <Page title="Bandwidth" intro="Fair sharing of the internet line between devices, and measured latency.">
      <Gate r={r} what="bandwidth">
        {(b) => {
          const hist = [...b.history].reverse(); // oldest first
          const series = (pick: (p: (typeof b.history)[number]["probes"][number]) => number | undefined, cls: string) =>
            hist.map((h) => {
              const v = h.probes.filter((p) => p.class === cls && p.ok).map(pick).filter((x): x is number => x !== undefined);
              return v.length ? Math.max(...v) : undefined;
            });
          const loss = hist.map((h) => Math.max(0, ...h.probes.map((p) => p.loss_pct ?? 0)));
          return (
            <>
              <Card title="Scheduler">
                {b.mode ? (
                  <dl className="kv">
                    <dt>Mode</dt>
                    <dd>
                      <Badge tone="info">{b.mode}</Badge>
                    </dd>
                    <dt>Shaped to</dt>
                    <dd>
                      {kbit(b.download_kbit)} down / {kbit(b.upload_kbit)} up
                    </dd>
                    {b.group_priority && Object.keys(b.group_priority).length > 0 && (
                      <>
                        <dt>Group priority</dt>
                        <dd>{Object.entries(b.group_priority).map(([g, p]) => `${g}: ${p}`).join(", ")}</dd>
                      </>
                    )}
                  </dl>
                ) : (
                  <Empty>No bandwidth scheduler is configured.</Empty>
                )}
              </Card>

              <Card title="Per-device limits">
                {b.device_limits.length === 0 ? (
                  <Empty>No per-device limits are set; every device gets a fair share.</Empty>
                ) : (
                  <Table label="Per-device limits">
                    <thead>
                      <tr>
                        <th>Device</th>
                        <th>Priority</th>
                        <th>Down cap</th>
                        <th>Up cap</th>
                      </tr>
                    </thead>
                    <tbody>
                      {b.device_limits.map((l) => (
                        <tr key={l.ip}>
                          <td>
                            {l.name || "—"} <span className="muted mono">{l.ip}</span>
                          </td>
                          <td>{l.priority ?? l.group ?? "default"}</td>
                          <td>{kbit(l.cap_down_kbit)}</td>
                          <td>{kbit(l.cap_up_kbit)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </Table>
                )}
              </Card>

              <Card title="Live scheduler counters">
                {b.stats ? (
                  <>
                    {(["download", "upload"] as const).map((dir) => (
                      <div key={dir}>
                        <h3>{dir === "download" ? "Download (to devices)" : "Upload (to internet)"}</h3>
                        <Table label={dir}>
                          <thead>
                            <tr>
                              <th>Queue</th>
                              <th>Sent</th>
                              <th>Packets</th>
                              <th>Dropped</th>
                              <th>Over limit</th>
                              <th>Backlog</th>
                            </tr>
                          </thead>
                          <tbody>
                            {b.stats![dir].map((q) => (
                              <tr key={q.handle + q.kind}>
                                <td>
                                  {q.kind} <span className="muted mono">{q.handle}</span>
                                </td>
                                <td>{bytes(q.bytes)}</td>
                                <td>{q.packets}</td>
                                <td>{q.drops}</td>
                                <td>{q.overlimits}</td>
                                <td>{bytes(q.backlog)}</td>
                              </tr>
                            ))}
                          </tbody>
                        </Table>
                      </div>
                    ))}
                    <p className="muted small">Counters since the scheduler was applied, read at {fmtISO(b.stats.time)}. Live per-device rates are not recorded yet.</p>
                  </>
                ) : (
                  <Empty>Counters are not available{b.stats_error ? `: ${b.stats_error}` : "."}</Empty>
                )}
              </Card>

              <Card title="Latency and loss history">
                {hist.length === 0 ? (
                  <Empty>No diagnostics snapshots yet. Run a diagnostics check to start the history.</Empty>
                ) : (
                  <>
                    <dl className="kv">
                      <dt>Gateway latency</dt>
                      <dd>
                        <Sparkline values={series((p) => p.rtt_avg_ms, "gateway")} label="Gateway latency" unit="ms" />
                      </dd>
                      <dt>Internet latency</dt>
                      <dd>
                        <Sparkline values={series((p) => p.rtt_avg_ms ?? p.latency_ms, "internet")} label="Internet latency" unit="ms" />
                      </dd>
                      <dt>Worst packet loss</dt>
                      <dd>
                        <Sparkline values={loss} label="Packet loss" unit="%" />
                      </dd>
                    </dl>
                    <p className="muted small">
                      {hist.length} snapshot(s), {fmtISO(hist[0].time)} to {fmtISO(hist[hist.length - 1].time)}. Gaps mean no measurement was taken.
                    </p>
                    <h3>Latest diagnoses</h3>
                    {b.history[0].diagnoses.length === 0 ? (
                      <Empty>The latest snapshot found no problems.</Empty>
                    ) : (
                      b.history[0].diagnoses.map((d) => (
                        <details key={d.id} className="detail">
                          <summary>
                            <Badge tone={d.confidence === "confirmed" ? "bad" : "warn"}>{d.confidence}</Badge> {d.title}
                          </summary>
                          <ul>
                            {d.evidence.map((e) => (
                              <li key={e}>{e}</li>
                            ))}
                          </ul>
                          <p className="small">
                            <strong>Next test:</strong> {d.next_test}
                          </p>
                        </details>
                      ))
                    )}
                  </>
                )}
              </Card>
            </>
          );
        }}
      </Gate>
    </Page>
  );
}
