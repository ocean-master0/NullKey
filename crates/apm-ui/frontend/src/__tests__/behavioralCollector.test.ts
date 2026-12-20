import { afterEach, describe, expect, it, vi } from "vitest";
import { KeystrokeCadenceTracker } from "../lib/behavioralCollector";

describe("KeystrokeCadenceTracker", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("returns null below minimum dwell/flight thresholds and resets cleanly", () => {
    let now = 0;
    vi.spyOn(performance, "now").mockImplementation(() => now);
    const tracker = new KeystrokeCadenceTracker();

    now = 100;
    tracker.recordKeyDown();
    now = 180;
    tracker.recordKeyUp();

    expect(tracker.sampleCount()).toBe(1);
    expect(tracker.summarizeAndReset()).toBeNull();
    expect(tracker.sampleCount()).toBe(0);
  });

  it("computes accurate dwell and flight means while filtering invalid outliers", () => {
    let now = 0;
    vi.spyOn(performance, "now").mockImplementation(() => now);
    const tracker = new KeystrokeCadenceTracker();

    // Key 1: dwell 80ms
    now = 100;
    tracker.recordKeyDown();
    now = 180;
    tracker.recordKeyUp();

    // Outlier dwell (2ms < 10ms) ignored, valid flight 50ms recorded
    now = 230;
    tracker.recordKeyDown();
    now = 232;
    tracker.recordKeyUp();

    // Key 2: flight 100ms, dwell 100ms
    now = 332;
    tracker.recordKeyDown();
    now = 432;
    tracker.recordKeyUp();

    // Key 3: flight 90ms, dwell 120ms
    now = 522;
    tracker.recordKeyDown();
    now = 642;
    tracker.recordKeyUp();

    expect(tracker.sampleCount()).toBe(3);
    const summary = tracker.summarizeAndReset();
    expect(summary).not.toBeNull();
    expect(summary!.dwell_mean_ms).toBeCloseTo(100, 3);
    expect(summary!.flight_mean_ms).toBeCloseTo(80, 3);
    expect(summary!.flight_std_ms).toBeGreaterThan(0);
    expect(tracker.sampleCount()).toBe(0);
  });

  it("handles key rollover and trims single mid-password outlier spikes on >=5 samples", () => {
    let now = 0;
    vi.spyOn(performance, "now").mockImplementation(() => now);
    const tracker = new KeystrokeCadenceTracker();

    // Key A down at 100, Key B down at 150 (rollover overlap), Key A up at 185 (85ms), Key B up at 235 (85ms)
    now = 100;
    tracker.recordKeyDown();
    now = 150;
    tracker.recordKeyDown();
    now = 185;
    tracker.recordKeyUp();
    now = 235;
    tracker.recordKeyUp();

    // Add 3 more steady keys + 1 huge pause outlier in flight (1500ms)
    const steps: Array<[number, number]> = [
      [330, 420],
      [510, 600],
      [2100, 2200], // huge pause before pressing key
      [2290, 2380],
    ];
    for (const [d, u] of steps) {
      now = d;
      tracker.recordKeyDown();
      now = u;
      tracker.recordKeyUp();
    }

    const summary = tracker.summarizeAndReset();
    expect(summary).not.toBeNull();
    expect(summary!.dwell_mean_ms).toBeGreaterThan(80);
    expect(summary!.dwell_mean_ms).toBeLessThan(100);
    // Trimmed flight mean must ignore the 1500ms outlier pause
    expect(summary!.flight_mean_ms).toBeLessThan(120);
    expect(summary!.flight_std_ms).toBeDefined();
  });
});
