import type { z } from "zod";

// ApiError carries the backend's code so screens can tell "not signed in",
// "not allowed" and "not set up" apart from a failure.
export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message);
  }
  get unauthenticated() {
    return this.status === 401;
  }
  get forbidden() {
    return this.status === 403;
  }
  get notConfigured() {
    return this.status === 404 && this.code === "not-configured";
  }
}

let csrf = "";
let onUnauthenticated: () => void = () => {};

export function setCsrf(token: string) {
  csrf = token;
}
export function setUnauthenticatedHandler(f: () => void) {
  onUnauthenticated = f;
}

async function call(method: string, path: string, body?: BodyInit | null, headers: Record<string, string> = {}): Promise<unknown> {
  const h: Record<string, string> = { Accept: "application/json", ...headers };
  if (method !== "GET") h["X-CSRF-Token"] = csrf;
  let res: Response;
  try {
    res = await fetch(path, { method, body, headers: h, credentials: "same-origin", cache: "no-store" });
  } catch {
    throw new ApiError(0, "network", "Cannot reach the NetShield server.");
  }
  let data: unknown = null;
  try {
    data = await res.json();
  } catch {
    /* an empty or non-JSON body is handled below */
  }
  if (!res.ok) {
    const e = (data ?? {}) as { error?: string; code?: string };
    const err = new ApiError(res.status, e.code ?? "error", e.error ?? `The server answered ${res.status}.`);
    if (err.unauthenticated && path !== "/api/v1/auth/login") onUnauthenticated();
    throw err;
  }
  return data;
}

// Every response is parsed against its schema; a shape the UI does not expect
// is an error shown to the user, never silently rendered.
function parse<T extends z.ZodType>(schema: T, data: unknown): z.infer<T> {
  const r = schema.safeParse(data);
  if (!r.success) throw new ApiError(0, "bad-response", "The server sent data this version of the dashboard does not understand.");
  return r.data;
}

export const api = {
  async get<T extends z.ZodType>(path: string, schema: T): Promise<z.infer<T>> {
    return parse(schema, await call("GET", path));
  },
  async post<T extends z.ZodType>(path: string, body: unknown, schema: T): Promise<z.infer<T>> {
    return parse(schema, await call("POST", path, JSON.stringify(body), { "Content-Type": "application/json" }));
  },
  async upload<T extends z.ZodType>(path: string, file: File, schema: T): Promise<z.infer<T>> {
    return parse(schema, await call("POST", path, file, { "Content-Type": "application/octet-stream" }));
  },
};
