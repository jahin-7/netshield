// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "./api/client";
import { ActionDialog, ErrorBox, Gate } from "./components/ui";
import { agoUnix, bytes, fmtISO, isSet, kbit, utcMs } from "./format";
import type { Resource } from "./hooks";

afterEach(cleanup);

function res<T>(p: Partial<Resource<T>>): Resource<T> {
  return { data: undefined, error: undefined, loading: false, stale: false, updatedAt: undefined, refresh: () => {}, ...p };
}

describe("states", () => {
  it("shows loading, then data", () => {
    const { rerender } = render(<Gate r={res<string>({ loading: true })} what="devices">{(d) => <p>{d}</p>}</Gate>);
    expect(screen.getByRole("status").textContent).toContain("Loading devices");
    rerender(<Gate r={res({ data: "hello" })} what="devices">{(d) => <p>{d}</p>}</Gate>);
    expect(screen.getByText("hello")).toBeTruthy();
  });

  it("shows the error with a retry when there is nothing to show", () => {
    const retry = vi.fn();
    render(<Gate r={res<string>({ error: new ApiError(500, "internal", "boom"), refresh: retry })} what="x">{() => null}</Gate>);
    expect(screen.getByRole("alert").textContent).toContain("boom");
    fireEvent.click(screen.getByText("Try again"));
    expect(retry).toHaveBeenCalled();
  });

  it("keeps old data on screen but warns that it is stale", () => {
    render(<Gate r={res({ data: "old value", stale: true, error: new ApiError(0, "network", "Cannot reach the NetShield server."), updatedAt: Date.now() - 60000 })} what="x">{(d) => <p>{d}</p>}</Gate>);
    expect(screen.getByText("old value")).toBeTruthy();
    expect(screen.getByRole("status").textContent).toContain("may be out of date");
  });

  it("says 'not set up' for a missing configuration and 'not allowed' for permission errors", () => {
    const { rerender } = render(<ErrorBox error={new ApiError(404, "not-configured", "x")} />);
    expect(screen.getByRole("status").textContent).toContain("Not set up");
    rerender(<ErrorBox error={new ApiError(403, "forbidden", "x")} />);
    expect(screen.getByRole("alert").textContent).toContain("Not allowed");
  });
});

describe("ActionDialog", () => {
  const base = { title: "Lift action", effect: "This ends the block.", submitLabel: "Lift now", onClose: () => {}, onDone: () => {} };

  it("cannot be submitted without the required reason", () => {
    render(<ActionDialog {...base} fields={[{ name: "reason", label: "Reason", type: "textarea", required: true }]} onSubmit={async () => {}} />);
    const btn = screen.getByRole("button", { name: "Lift now" }) as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "false alarm" } });
    expect(btn.disabled).toBe(false);
  });

  it("sends the values and closes on success", async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    const onClose = vi.fn();
    const onDone = vi.fn();
    render(<ActionDialog {...base} onClose={onClose} onDone={onDone} fields={[{ name: "reason", label: "Reason", type: "textarea", required: true }]} onSubmit={onSubmit} />);
    fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "false alarm" } });
    fireEvent.click(screen.getByRole("button", { name: "Lift now" }));
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(onSubmit).toHaveBeenCalledWith({ reason: "false alarm" });
    expect(onDone).toHaveBeenCalled();
  });

  it("shows the backend's refusal and stays open", async () => {
    const onClose = vi.fn();
    render(<ActionDialog {...base} onClose={onClose} fields={[]} onSubmit={async () => { throw new ApiError(422, "rejected", "refused: the gateway address is protected"); }} />);
    fireEvent.click(screen.getByRole("button", { name: "Lift now" }));
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("gateway address is protected"));
    expect(onClose).not.toHaveBeenCalled();
  });

  it("closes on Escape and is labelled as a dialog", () => {
    const onClose = vi.fn();
    render(<ActionDialog {...base} onClose={onClose} fields={[]} onSubmit={async () => {}} />);
    expect(screen.getByRole("dialog").getAttribute("aria-modal")).toBe("true");
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onClose).toHaveBeenCalled();
  });
});

describe("format", () => {
  it("treats the Go zero time as not set", () => {
    expect(isSet("0001-01-01T00:00:00Z")).toBe(false);
    expect(fmtISO("0001-01-01T00:00:00Z")).toBe("—");
    expect(isSet("2026-01-01T00:00:00Z")).toBe(true);
  });
  it("formats sizes, rates and ages", () => {
    expect(bytes(0)).toBe("0 B");
    expect(bytes(1536)).toBe("1.5 KB");
    expect(kbit(40000)).toBe("40 Mbit/s");
    expect(kbit(undefined)).toBe("—");
    expect(agoUnix(0)).toBe("never");
    expect(agoUnix(1000, 1000 * 1000 + 120000)).toBe("2 min ago");
  });
  it("reads alert times as milliseconds", () => {
    expect(utcMs(1797622478000)).toBe("2026-12-18T19:34:38.000Z");
    expect(utcMs(0)).toBe("");
  });
});

describe("reports page", () => {
  const body = (kind: string) => ({
    schema: 1, kind, title: "Daily operations report", generated_at: "2027-01-15T08:00:00Z", from: "2027-01-14T00:00:00Z", to: "2027-01-15T00:00:00Z", timezone: "Asia/Dhaka",
    coverage: [{ source: "ids", status: "not-configured", records: 0 }], warnings: ["ids is not set up on this machine, so this report has no ids data."],
    sections: [{ title: "Devices", basis: "measured", tables: [{ name: "devices", columns: ["name"], rows: [["laptop"]] }] }],
  });
  const list = { reports: [{ id: "m-daily-ops-1", kind: "daily-ops", title: "Daily operations report", generated_at: "2027-01-15T08:00:00Z", from: "2027-01-14T00:00:00Z", to: "2027-01-15T00:00:00Z", scheduled: false, warnings: 1 }], kinds: ["daily-ops", "incident"], timezone: "Asia/Dhaka", damaged_files: 0, as_of: "2027-01-15T08:00:00Z" };

  it("lists reports, shows gaps as gaps and links authenticated downloads", async () => {
    vi.stubGlobal("fetch", vi.fn(async (p: string) => new Response(JSON.stringify(p.endsWith("/reports") ? list : { id: "m-daily-ops-1", report: body("daily-ops") }), { status: 200 })));
    const { ReportsPage } = await import("./pages/Reports");
    render(<ReportsPage />);
    await waitFor(() => expect(screen.getByText("Daily operations")).toBeTruthy());
    const pdf = screen.getByText("PDF").closest("a");
    expect(pdf?.getAttribute("href")).toBe("/api/v1/reports/m-daily-ops-1?format=pdf");
    fireEvent.click(screen.getByText("Daily operations"));
    await waitFor(() => expect(screen.getByText("not-configured")).toBeTruthy());
    expect(screen.getByText(/has no ids data/)).toBeTruthy();
    expect(screen.getByText("measured")).toBeTruthy();
    vi.unstubAllGlobals();
  });
});

describe("notifications page", () => {
  it("shows failures and never offers a push when pushing is off", async () => {
    const d = {
      enabled: false,
      settings: { min_level: "high", quiet_start: "23:00", quiet_end: "07:00", timezone: "Asia/Dhaka", critical_bypass_quiet: true, cooldown_minutes: 30, max_per_hour: 10, server: "", token_configured: false },
      counts: { failed: 1 },
      inbox: [{ id: 1, ref: "finding:1", ts: 1800000000, severity: "high", source: "correlation", title: "A security finding needs review.", status: "failed", attempts: 3, error: "ntfy answered 503", delivery_ts: 1800000000 }],
    };
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(d), { status: 200 })));
    const { NotificationsPage } = await import("./pages/Notifications");
    render(<NotificationsPage />);
    await waitFor(() => expect(screen.getByText("ntfy answered 503")).toBeTruthy());
    expect(screen.getByText("push failed")).toBeTruthy();
    expect(screen.getByText(/switched off/)).toBeTruthy();
    expect(screen.queryByText(/Send a test push/)).toBeNull();
    vi.unstubAllGlobals();
  });
});

describe("remote access page", () => {
  it("shows a failing safety check and the sign-in log", async () => {
    const d = {
      available: true, state: "Running", published: [], peers: [],
      self: { name: "netshield", ips: ["100.100.1.1"], online: true, tags: ["tag:netshield-server"] },
      checks: [{ name: "Funnel is off", state: "bad", detail: "Funnel is ON: part of this server is reachable from the public internet." }],
      access: [{ ts: "2027-01-15T07:00:00Z", user: "alice", ip: "100.64.0.9", event: "remote-access", tailnet_user: "owner@example.com" }],
      as_of: "2027-01-15T08:00:00Z",
    };
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(d), { status: 200 })));
    const { RemotePage } = await import("./pages/Remote");
    render(<RemotePage />);
    await waitFor(() => expect(screen.getByText("Funnel is off")).toBeTruthy());
    expect(screen.getByText("bad")).toBeTruthy();
    expect(screen.getByText(/reachable from the public internet/)).toBeTruthy();
    expect(screen.getByText(/tailnet login owner@example.com/)).toBeTruthy();
    vi.unstubAllGlobals();
  });

  it("explains that a viewer is not allowed", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error: "this needs an administrator account", code: "forbidden" }), { status: 403 })));
    const { RemotePage } = await import("./pages/Remote");
    render(<RemotePage />);
    await waitFor(() => expect(screen.getByRole("alert")).toBeTruthy());
    vi.unstubAllGlobals();
  });
});
