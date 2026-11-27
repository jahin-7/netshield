import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { ApiError, api, setCsrf, setUnauthenticatedHandler } from "./client";
import { Devices, Overview } from "./schemas";

function respond(status: number, body: unknown) {
  return vi.fn().mockImplementation(async () => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));
}

afterEach(() => vi.unstubAllGlobals());

describe("api client", () => {
  it("sends the CSRF token on changes but not on reads", async () => {
    const f = respond(200, { ok: true });
    vi.stubGlobal("fetch", f);
    setCsrf("tok123");
    await api.get("/api/v1/x", z.object({ ok: z.boolean() }));
    await api.post("/api/v1/x", { a: 1 }, z.object({ ok: z.boolean() }));
    expect((f.mock.calls[0][1].headers as Record<string, string>)["X-CSRF-Token"]).toBeUndefined();
    expect((f.mock.calls[1][1].headers as Record<string, string>)["X-CSRF-Token"]).toBe("tok123");
    expect(f.mock.calls[1][1].credentials).toBe("same-origin");
  });

  it("turns server errors into ApiError with the backend's code and text", async () => {
    vi.stubGlobal("fetch", respond(422, { error: "refused: that address is protected", code: "rejected" }));
    const err = await api.post("/api/v1/x", {}, z.object({})).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).message).toBe("refused: that address is protected");
    expect((err as ApiError).status).toBe(422);
  });

  it("recognises not-configured, forbidden and unauthenticated", async () => {
    const seen = vi.fn();
    setUnauthenticatedHandler(seen);
    vi.stubGlobal("fetch", respond(404, { error: "x", code: "not-configured" }));
    expect(((await api.get("/api/v1/firewall", z.object({})).catch((e) => e)) as ApiError).notConfigured).toBe(true);
    vi.stubGlobal("fetch", respond(403, { error: "x", code: "forbidden" }));
    expect(((await api.get("/api/v1/audit", z.object({})).catch((e) => e)) as ApiError).forbidden).toBe(true);
    vi.stubGlobal("fetch", respond(401, { error: "x", code: "unauthenticated" }));
    await api.get("/api/v1/devices", z.object({})).catch(() => {});
    expect(seen).toHaveBeenCalledTimes(1);
    // a wrong password is not a lost session
    await api.post("/api/v1/auth/login", {}, z.object({})).catch(() => {});
    expect(seen).toHaveBeenCalledTimes(1);
  });

  it("reports an unreachable server", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("failed")));
    const err = (await api.get("/api/v1/x", z.object({})).catch((e) => e)) as ApiError;
    expect(err.code).toBe("network");
  });

  it("refuses data that does not match the schema instead of rendering it", async () => {
    vi.stubGlobal("fetch", respond(200, { devices: [{ mac: 5 }] }));
    const err = (await api.get("/api/v1/devices", Devices).catch((e) => e)) as ApiError;
    expect(err.code).toBe("bad-response");
  });

  it("treats null lists from the server as empty", async () => {
    vi.stubGlobal("fetch", respond(200, { devices: null, as_of: "2026-01-01T00:00:00Z", online_window_minutes: 15 }));
    const d = await api.get("/api/v1/devices", Devices);
    expect(d.devices).toEqual([]);
  });

  it("parses an overview", async () => {
    vi.stubGlobal(
      "fetch",
      respond(200, { as_of: "2026-01-01T00:00:00Z", devices: { total: 3 }, alerts_24h: {}, findings: {}, firewall: {}, scans: {}, agents: {}, protection: [{ name: "DNS protection", state: "ok" }], open_diagnoses: 0, notes: [] }),
    );
    const o = await api.get("/api/v1/overview", Overview);
    expect(o.protection[0].state).toBe("ok");
  });
});
