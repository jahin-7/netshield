import { useRef, useState } from "react";
import { z } from "zod";
import { ApiError, api } from "../api/client";
import { Scan, Scanner as ScannerSchema } from "../api/schemas";
import { useIsAdmin } from "../auth";
import { ActionDialog, Badge, Card, Empty, Gate, Page, Table } from "../components/ui";
import { bytes, fmtISO, utcISO } from "../format";
import { useResource } from "../hooks";

const verdictTone = (v: string) => (({ clean: "ok", infected: "bad", suspicious: "warn", error: "warn", rejected: "warn" }) as Record<string, "ok" | "bad" | "warn">)[v] ?? "muted";
const ok = z.object({ ok: z.boolean(), location: z.string().optional() });

export function ScannerPage() {
  const r = useResource("/api/v1/scanner", ScannerSchema, 15000);
  const admin = useIsAdmin();
  const file = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Scan>();
  const [error, setError] = useState("");
  const [decide, setDecide] = useState<{ s: Scan; op: "release" | "delete" }>();

  const upload = async (e: React.FormEvent) => {
    e.preventDefault();
    const f = file.current?.files?.[0];
    if (!f) return;
    setBusy(true);
    setError("");
    setResult(undefined);
    try {
      setResult(await api.upload(`/api/v1/scanner/upload?name=${encodeURIComponent(f.name)}`, f, Scan));
      if (file.current) file.current.value = "";
      r.refresh();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "The upload failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Page title="File scanner" intro="Submit a file to check it. Files are never opened or run. A scan that fails is never treated as clean.">
      <Gate r={r} what="scanner">
        {(s) => (
          <>
            <Card title="Engine">
              <p>
                <Badge tone={s.engine === "running" ? "ok" : "muted"}>{s.engine}</Badge> <span className="muted small">{s.engine_note}</span>
              </p>
              <p className="small muted">
                Signature scanning (ClamAV){s.yara ? " plus pinned YARA rules" : ""}. It finds known malware, not everything. Limit {bytes(s.max_bytes)} per file, {s.uploads_per_minute} per minute.
              </p>
              {Object.entries(s.held).map(([where, n]) => (
                <div key={where} className="notice notice-warn">
                  {n} file(s) held in {where} awaiting your review.
                </div>
              ))}
            </Card>

            {admin && (
              <Card title="Scan a file">
                <form className="inline-form" onSubmit={upload}>
                  <input ref={file} type="file" aria-label="File to scan" required />
                  <button className="btn btn-primary" disabled={busy}>
                    {busy ? "Scanning…" : "Upload and scan"}
                  </button>
                </form>
                {error && (
                  <div className="notice notice-bad" role="alert">
                    {error}
                  </div>
                )}
                {result && (
                  <div className={`notice notice-${result.verdict === "clean" ? "ok" : "warn"}`} role="status">
                    <strong>{result.name}:</strong> {result.verdict}
                    {result.signature && ` (${result.signature})`}. {result.reason}
                  </div>
                )}
              </Card>
            )}

            <Card title="Results">
              {s.scans.length === 0 ? (
                <Empty>No files have been scanned yet.</Empty>
              ) : (
                <Table label="Scan results">
                  <thead>
                    <tr>
                      <th>File</th>
                      <th>Verdict</th>
                      <th>Type</th>
                      <th>Where</th>
                      <th>Scanned</th>
                      {admin && <th />}
                    </tr>
                  </thead>
                  <tbody>
                    {s.scans.map((x) => (
                      <tr key={x.id}>
                        <td>
                          {x.name}
                          <div className="muted small mono" title={x.sha256}>
                            {x.sha256.slice(0, 16)}… · {bytes(x.size)}
                          </div>
                        </td>
                        <td>
                          <Badge tone={verdictTone(x.verdict)}>{x.verdict}</Badge>
                          {x.signature && <div className="small">{x.signature}</div>}
                          {x.yara_matches.length > 0 && <div className="small">rules: {x.yara_matches.join(", ")}</div>}
                          {x.reason && <div className="muted small">{x.reason}</div>}
                        </td>
                        <td>
                          {x.detected_type}
                          {x.executable && <div className="small">executable</div>}
                          {x.name_mismatch && <div className="small">name does not match the contents</div>}
                        </td>
                        <td>
                          {x.location}
                          {x.released_by && <div className="muted small">released by {x.released_by}</div>}
                        </td>
                        <td title={utcISO(x.created_at)}>{fmtISO(x.created_at)}</td>
                        {admin && (
                          <td className="row-actions">
                            {(x.location === "quarantine" || x.location === "unscanned") && (
                              <>
                                <button className="btn btn-small" onClick={() => setDecide({ s: x, op: "release" })}>
                                  Release
                                </button>
                                <button className="btn btn-small btn-danger" onClick={() => setDecide({ s: x, op: "delete" })}>
                                  Delete
                                </button>
                              </>
                            )}
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )}
            </Card>
          </>
        )}
      </Gate>
      {decide && (
        <ActionDialog
          title={`${decide.op === "release" ? "Release" : "Delete"} ${decide.s.name}`}
          danger
          effect={
            decide.op === "release" ? (
              <>
                This takes the file out of quarantine. Its contents are re-checked against the recorded hash first. You are deciding it is safe despite the verdict <strong>{decide.s.verdict}</strong>.
              </>
            ) : (
              "This permanently deletes the held file. The scan record and your decision stay in the audit trail."
            )
          }
          fields={[{ name: "reason", label: "Reason", type: "textarea", required: true }]}
          submitLabel={decide.op === "release" ? "Release file" : "Delete file"}
          onSubmit={async (v) => {
            await api.post(`/api/v1/scanner/${decide.s.id}/${decide.op}`, { confirm: true, reason: v.reason.trim() }, ok);
          }}
          onClose={() => setDecide(undefined)}
          onDone={r.refresh}
        />
      )}
    </Page>
  );
}
