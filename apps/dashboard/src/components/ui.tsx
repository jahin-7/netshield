import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { ApiError } from "../api/client";
import { agoUnix } from "../format";
import type { Resource } from "../hooks";

export function Badge({ tone, children }: { tone: "ok" | "warn" | "bad" | "info" | "muted"; children: ReactNode }) {
  return <span className={`badge badge-${tone}`}>{children}</span>;
}

export function levelTone(level: string): "bad" | "warn" | "info" | "muted" {
  switch (level) {
    case "high":
      return "bad";
    case "medium":
      return "warn";
    case "low":
      return "info";
    default:
      return "muted";
  }
}

export function Card({ title, children, actions }: { title?: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <section className="card">
      {(title || actions) && (
        <header className="card-head">
          {title && <h2>{title}</h2>}
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="empty">{children}</p>;
}

export function Loading({ what }: { what: string }) {
  return (
    <p className="loading" role="status">
      Loading {what}…
    </p>
  );
}

export function ErrorBox({ error, retry }: { error: ApiError; retry?: () => void }) {
  if (error.notConfigured) {
    return (
      <div className="notice notice-info" role="status">
        <strong>Not set up on this server.</strong> This part of NetShield has no configuration here yet.
      </div>
    );
  }
  if (error.forbidden) {
    return (
      <div className="notice notice-warn" role="alert">
        <strong>Not allowed.</strong> Your account does not have permission to see or do this.
      </div>
    );
  }
  return (
    <div className="notice notice-bad" role="alert">
      <strong>Could not load.</strong> {error.message}
      {retry && (
        <>
          {" "}
          <button className="link" onClick={retry}>
            Try again
          </button>
        </>
      )}
    </div>
  );
}

// Shows data-freshness: a visible warning when the last refresh failed.
export function StaleNote({ r }: { r: Resource<unknown> }) {
  if (!r.stale) return null;
  return (
    <div className="notice notice-warn" role="status">
      <strong>This data may be out of date.</strong> The last refresh {r.error ? `failed (${r.error.message})` : "is overdue"}; showing what was
      loaded {agoUnix(r.updatedAt ? r.updatedAt / 1000 : undefined)}.{" "}
      <button className="link" onClick={r.refresh}>
        Refresh now
      </button>
    </div>
  );
}

// Gate renders the loading, error, stale and loaded states for one resource.
export function Gate<T>({ r, what, children }: { r: Resource<T>; what: string; children: (d: T) => ReactNode }) {
  if (r.loading) return <Loading what={what} />;
  if (r.data === undefined) return r.error ? <ErrorBox error={r.error} retry={r.refresh} /> : null;
  return (
    <>
      <StaleNote r={r} />
      {children(r.data)}
    </>
  );
}

export function Page({ title, intro, children, actions }: { title: string; intro?: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{title}</h1>
          {intro && <p className="intro">{intro}</p>}
        </div>
        {actions && <div className="page-actions">{actions}</div>}
      </div>
      {children}
    </div>
  );
}

export function Stat({ label, value, hint, tone }: { label: string; value: ReactNode; hint?: string; tone?: "ok" | "warn" | "bad" }) {
  return (
    <div className={`stat${tone ? ` stat-${tone}` : ""}`}>
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
      {hint && <div className="stat-hint">{hint}</div>}
    </div>
  );
}

export function Table({ children, label }: { children: ReactNode; label: string }) {
  return (
    <div className="table-wrap" role="region" aria-label={label} tabIndex={0}>
      <table>{children}</table>
    </div>
  );
}

// Dialog is a modal with focus handling; Escape closes it.
export function Dialog({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  const id = useId();
  useEffect(() => {
    const prev = document.activeElement as HTMLElement | null;
    ref.current?.querySelector<HTMLElement>("textarea, input, select, button")?.focus();
    const key = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    document.addEventListener("keydown", key);
    return () => {
      document.removeEventListener("keydown", key);
      prev?.focus();
    };
  }, [onClose]);
  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="dialog" role="dialog" aria-modal="true" aria-labelledby={id} ref={ref}>
        <h2 id={id}>{title}</h2>
        {children}
      </div>
    </div>
  );
}

export type Field = { name: string; label: string; type?: "text" | "textarea" | "select" | "number"; options?: { value: string; label: string }[]; required?: boolean; placeholder?: string; initial?: string };

// ActionDialog is the single way a change is confirmed: it states what will
// happen, collects the fields, and shows the backend's own refusal text.
export function ActionDialog({
  title,
  effect,
  fields,
  submitLabel,
  danger,
  onSubmit,
  onClose,
  onDone,
}: {
  title: string;
  effect: ReactNode;
  fields: Field[];
  submitLabel: string;
  danger?: boolean;
  onSubmit: (values: Record<string, string>) => Promise<string | void>;
  onClose: () => void;
  onDone: () => void;
}) {
  const [values, setValues] = useState<Record<string, string>>(() => Object.fromEntries(fields.map((f) => [f.name, f.initial ?? ""])));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState("");
  const missing = fields.some((f) => f.required && !values[f.name]?.trim());
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const msg = await onSubmit(values);
      onDone();
      if (msg) setResult(msg);
      else onClose();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Something went wrong.");
    } finally {
      setBusy(false);
    }
  };
  if (result)
    return (
      <Dialog title={title} onClose={onClose}>
        <p>{result}</p>
        <div className="dialog-buttons">
          <button className="btn" onClick={onClose}>
            Close
          </button>
        </div>
      </Dialog>
    );
  return (
    <Dialog title={title} onClose={onClose}>
      <form onSubmit={submit}>
        <div className={`notice ${danger ? "notice-warn" : "notice-info"}`}>{effect}</div>
        {fields.map((f) => (
          <label className="field" key={f.name}>
            <span>
              {f.label}
              {f.required && " *"}
            </span>
            {f.type === "textarea" ? (
              <textarea value={values[f.name]} placeholder={f.placeholder} maxLength={300} rows={3} onChange={(e) => setValues({ ...values, [f.name]: e.target.value })} />
            ) : f.type === "select" ? (
              <select value={values[f.name]} onChange={(e) => setValues({ ...values, [f.name]: e.target.value })}>
                {f.options?.map((o) => (
                  <option key={o.value} value={o.value}>
                    {o.label}
                  </option>
                ))}
              </select>
            ) : (
              <input type={f.type ?? "text"} value={values[f.name]} placeholder={f.placeholder} onChange={(e) => setValues({ ...values, [f.name]: e.target.value })} />
            )}
          </label>
        ))}
        {error && (
          <div className="notice notice-bad" role="alert">
            {error}
          </div>
        )}
        <div className="dialog-buttons">
          <button type="button" className="btn btn-quiet" onClick={onClose}>
            Cancel
          </button>
          <button className={`btn ${danger ? "btn-danger" : "btn-primary"}`} disabled={busy || missing}>
            {busy ? "Working…" : submitLabel}
          </button>
        </div>
      </form>
    </Dialog>
  );
}

export function Sparkline({ values, label, unit }: { values: (number | undefined)[]; label: string; unit: string }) {
  const pts = values.map((v, i) => ({ v, i })).filter((p): p is { v: number; i: number } => p.v !== undefined);
  if (pts.length < 2) return <span className="muted">not enough measurements</span>;
  const max = Math.max(...pts.map((p) => p.v), 1);
  const w = 160;
  const h = 36;
  const x = (i: number) => (i / (values.length - 1)) * w;
  const y = (v: number) => h - 2 - (v / max) * (h - 4);
  const d = pts.map((p, k) => `${k ? "L" : "M"}${x(p.i).toFixed(1)},${y(p.v).toFixed(1)}`).join(" ");
  const last = pts[pts.length - 1].v;
  return (
    <svg className="spark" viewBox={`0 0 ${w} ${h}`} role="img" aria-label={`${label}: latest ${last.toFixed(1)} ${unit}, highest ${max.toFixed(1)} ${unit}`}>
      <path d={d} fill="none" stroke="currentColor" strokeWidth="1.5" />
    </svg>
  );
}
