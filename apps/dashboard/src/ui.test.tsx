// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "./api/client";
import { ActionDialog, ErrorBox, Gate } from "./components/ui";
import { agoUnix, bytes, fmtISO, isSet, kbit } from "./format";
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
});
