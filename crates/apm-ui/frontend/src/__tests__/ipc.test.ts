import { describe, expect, it } from "vitest";
import { parseIpcError } from "../lib/ipc";

describe("parseIpcError", () => {
  it("parses structured IPC error objects with backoff metadata", () => {
    const parsed = parseIpcError({
      code: "AUTH_FAILED",
      message: "Wrong password",
      attempts_remaining: 2,
      backoff_seconds: 8,
    });
    expect(parsed).toEqual({
      code: "AUTH_FAILED",
      message: "Wrong password",
      attempts_remaining: 2,
      backoff_seconds: 8,
    });
  });

  it("parses JSON-serialized IPC error strings", () => {
    const raw = JSON.stringify({ code: "DUPLICATE_ENTRY", message: "Already exists" });
    expect(parseIpcError(raw)).toEqual({
      code: "DUPLICATE_ENTRY",
      message: "Already exists",
      attempts_remaining: undefined,
      backoff_seconds: undefined,
    });
  });

  it("falls back cleanly for plain strings and unknown values", () => {
    expect(parseIpcError("network timeout")).toEqual({
      code: "ERROR",
      message: "network timeout",
    });
    expect(parseIpcError(42)).toEqual({
      code: "ERROR",
      message: "42",
    });
  });
});
