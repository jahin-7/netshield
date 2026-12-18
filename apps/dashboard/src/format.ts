// Shared formatting. Times are shown in the viewer's timezone with the UTC
// time in a tooltip; a zero time from the server (year 1) means "not set".
const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" });

export function isSet(iso?: string): iso is string {
  return !!iso && !iso.startsWith("0001-");
}
export function fmtISO(iso?: string): string {
  return isSet(iso) ? dateTime.format(new Date(iso)) : "—";
}
export function fmtUnix(s?: number): string {
  return s ? dateTime.format(new Date(s * 1000)) : "—";
}
export function utcISO(iso?: string): string {
  return isSet(iso) ? new Date(iso).toISOString() : "";
}
export function utcUnix(s?: number): string {
  return s ? new Date(s * 1000).toISOString() : "";
}
// Intrusion-detection alerts and findings carry millisecond timestamps.
export function fmtMs(ms?: number): string {
  return ms ? dateTime.format(new Date(ms)) : "—";
}
export function utcMs(ms?: number): string {
  return ms ? new Date(ms).toISOString() : "";
}

export function ago(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 90) return `${s}s ago`;
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 129600) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}
export function agoISO(iso?: string, now = Date.now()): string {
  return isSet(iso) ? ago(now - new Date(iso).getTime()) : "never";
}
export function agoUnix(s?: number, now = Date.now()): string {
  return s ? ago(now - s * 1000) : "never";
}

export function bytes(n: number): string {
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 10 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}
export function kbit(n?: number): string {
  if (!n) return "—";
  return n >= 1000 ? `${(n / 1000).toFixed(n % 1000 ? 1 : 0)} Mbit/s` : `${n} kbit/s`;
}
export function duration(sec: number): string {
  if (sec < 90) return `${sec}s`;
  if (sec < 5400) return `${Math.round(sec / 60)} min`;
  if (sec < 129600) return `${Math.round(sec / 3600)} h`;
  return `${Math.round(sec / 86400)} d`;
}
