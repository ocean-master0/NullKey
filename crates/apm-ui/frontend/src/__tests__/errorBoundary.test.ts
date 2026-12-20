import { describe, expect, it, vi } from "vitest";

const invokeMock = vi.fn().mockResolvedValue({ id: "abc123def456" });
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
}));

import { ErrorBoundary, reportFrontendCrash } from "../components/ErrorBoundary";

describe("ErrorBoundary & crash reporting", () => {
  it("captures error details in derived state", () => {
    const err = new Error("Boom in workspace");
    const derived = ErrorBoundary.getDerivedStateFromError(err);
    expect(derived.hasError).toBe(true);
    expect(derived.message).toBe("Boom in workspace");
  });

  it("dispatches frontend crash report over IPC with sanitized defaults", async () => {
    const res = await reportFrontendCrash("frontend_error", "", "", "stack trace");
    expect(res).toEqual({ id: "abc123def456" });
    expect(invokeMock).toHaveBeenCalledWith("crash_report_record_frontend", {
      source: "frontend_error",
      location: "renderer",
      message: "Unknown renderer error",
      details: "stack trace",
    });
  });
});
