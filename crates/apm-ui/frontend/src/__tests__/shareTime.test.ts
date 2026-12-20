import { describe, expect, it } from "vitest";
import {
  MAX_SHARE_EXPIRY_SECS,
  MIN_SHARE_EXPIRY_SECS,
  computeExpirySeconds,
  formatShareDuration,
} from "../features/share/shareTime";

describe("formatShareDuration", () => {
  it("formats seconds, minutes, and hours with zero-padding", () => {
    expect(formatShareDuration(0)).toBe("00:00");
    expect(formatShareDuration(-15)).toBe("00:00");
    expect(formatShareDuration(45)).toBe("00:45");
    expect(formatShareDuration(125)).toBe("02:05");
    expect(formatShareDuration(3661)).toBe("01:01:01");
    expect(formatShareDuration(86_400)).toBe("24:00:00");
  });

  it("floors fractional seconds cleanly", () => {
    expect(formatShareDuration(59.9)).toBe("00:59");
  });
});

describe("computeExpirySeconds", () => {
  it("converts valid minute and hour values within 1m..=24h", () => {
    expect(computeExpirySeconds(1, "minutes")).toBe(MIN_SHARE_EXPIRY_SECS);
    expect(computeExpirySeconds(30, "minutes")).toBe(1800);
    expect(computeExpirySeconds(1, "hours")).toBe(3600);
    expect(computeExpirySeconds(24, "hours")).toBe(MAX_SHARE_EXPIRY_SECS);
    expect(computeExpirySeconds(1.5, "hours")).toBe(5400);
  });

  it("rejects out-of-range, zero, negative, and non-finite inputs", () => {
    expect(computeExpirySeconds(0, "minutes")).toBeNull();
    expect(computeExpirySeconds(-5, "minutes")).toBeNull();
    expect(computeExpirySeconds(0.5, "minutes")).toBeNull();
    expect(computeExpirySeconds(25, "hours")).toBeNull();
    expect(computeExpirySeconds(1441, "minutes")).toBeNull();
    expect(computeExpirySeconds(Number.NaN, "minutes")).toBeNull();
    expect(computeExpirySeconds(Number.POSITIVE_INFINITY, "hours")).toBeNull();
  });
});
