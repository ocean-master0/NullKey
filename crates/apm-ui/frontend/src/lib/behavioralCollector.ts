import {
  callIpc,
  type BehavioralWindowInput,
  type DeviceClass,
  type KeystrokeCadenceSummary,
} from "./ipc";

function mean(arr: number[]): number {
  if (arr.length === 0) return 0;
  return arr.reduce((a, b) => a + b, 0) / arr.length;
}

/**
 * Outlier-resistant trimmed mean: preserves exact mean on tiny samples (`< 4`),
 * and trims the single lowest and highest spikes on `>= 4` samples so one mid-password
 * pause or Backspace cannot skew the biometric cadence.
 */
function trimmedMean(arr: number[]): number {
  if (arr.length === 0) return 0;
  if (arr.length < 4) return mean(arr);
  const sorted = [...arr].sort((a, b) => a - b);
  return mean(sorted.slice(1, sorted.length - 1));
}

function stddev(arr: number[]): number {
  if (arr.length < 2) return 0;
  const m = trimmedMean(arr);
  const v = arr.reduce((acc, x) => acc + (x - m) ** 2, 0) / (arr.length - 1);
  return Math.sqrt(Math.max(0, v));
}

function percentile90(arr: number[]): number {
  if (arr.length === 0) return 0;
  const sorted = [...arr].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.floor(sorted.length * 0.9));
  return sorted[idx];
}

function computeEnvSignature(): string {
  const dprRaw = typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1;
  const dprBucket = Math.round(Math.min(4, Math.max(0.5, dprRaw)) * 2) / 2;
  const sw =
    typeof window !== "undefined" && window.screen?.width > 0
      ? window.screen.width
      : typeof window !== "undefined"
        ? window.innerWidth || 1280
        : 1280;
  const sh =
    typeof window !== "undefined" && window.screen?.height > 0
      ? window.screen.height
      : typeof window !== "undefined"
        ? window.innerHeight || 800
        : 800;
  const ratio = sh > 0 ? Math.round((sw / sh) * 10) : 16;
  return `dpr${dprBucket}:r${ratio}`;
}

function getNormalizationDiag(): number {
  const dprRaw = typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1;
  const dpr = Math.min(4, Math.max(0.5, dprRaw));
  const sw =
    typeof window !== "undefined" && window.screen?.width > 0
      ? window.screen.width
      : typeof window !== "undefined"
        ? window.innerWidth || 1280
        : 1280;
  const sh =
    typeof window !== "undefined" && window.screen?.height > 0
      ? window.screen.height
      : typeof window !== "undefined"
        ? window.innerHeight || 800
        : 800;
  return Math.max(400, Math.hypot(sw, sh) * dpr);
}

/**
 * Privacy-preserving, rollover-safe keystroke cadence tracker (`Spec 33`).
 * Strictly reads `performance.now()` timestamps — NEVER inspects `event.key`, `code`, or values.
 */
export class KeystrokeCadenceTracker {
  private pendingDowns: number[] = [];
  private lastUpTime: number | null = null;
  private dwells: number[] = [];
  private flights: number[] = [];

  recordKeyDown(): void {
    const now = performance.now();
    // Prune stale unclosed keydowns (> 1.5s) so missed keyup events don't corrupt rollover pairing.
    this.pendingDowns = this.pendingDowns.filter((t) => now - t <= 1500);
    if (this.pendingDowns.length < 40) {
      this.pendingDowns.push(now);
    }
    if (this.lastUpTime !== null) {
      const flight = now - this.lastUpTime;
      if (flight >= 10 && flight <= 2000 && this.flights.length < 120) {
        this.flights.push(flight);
      }
    }
  }

  recordKeyUp(): void {
    const now = performance.now();
    // Rollover-safe pairing: pick the most recent keydown that yields a valid human dwell
    // (`10..=1000ms`), falling back to FIFO pop so fast overlapping keys stay accurate.
    let matchedIdx = -1;
    for (let i = 0; i < this.pendingDowns.length; i++) {
      const hold = now - this.pendingDowns[i];
      if (hold >= 10 && hold <= 1000) {
        matchedIdx = i;
        break;
      }
    }
    if (matchedIdx >= 0) {
      const [down] = this.pendingDowns.splice(matchedIdx, 1);
      const hold = now - down;
      if (this.dwells.length < 120) {
        this.dwells.push(hold);
      }
    } else if (this.pendingDowns.length > 0) {
      // Drop expired/glitch entry (e.g. < 10ms bounce) cleanly without polluting dwells
      this.pendingDowns.shift();
    }
    this.lastUpTime = now;
  }

  sampleCount(): number {
    return this.dwells.length;
  }

  summarizeAndReset(): KeystrokeCadenceSummary | null {
    if (this.dwells.length < 3 || this.flights.length < 2) {
      this.reset();
      return null;
    }
    const summary: KeystrokeCadenceSummary = {
      dwell_mean_ms: trimmedMean(this.dwells),
      dwell_std_ms: stddev(this.dwells),
      flight_mean_ms: trimmedMean(this.flights),
      flight_std_ms: stddev(this.flights),
    };
    this.reset();
    return summary;
  }

  reset(): void {
    this.pendingDowns = [];
    this.lastUpTime = null;
    this.dwells = [];
    this.flights = [];
  }
}

interface PointerSample {
  nx: number;
  ny: number;
  t: number;
}

export interface BehavioralCollectorHandle {
  stop: () => void;
  getSnapshot: () => BehavioralWindowInput;
  flushNow: () => void;
}

const TOUCHPAD_STICKY_MS = 30_000;

/**
 * Collects anonymous screen/DPR-normalized neuromotor pointer & key timing statistics (`Spec 33`).
 * Never transmits coordinates, characters, passwords, or URLs.
 */
export function startBehavioralCollector(opts: {
  paused: () => boolean;
  onWindowProcessed?: () => void;
}): BehavioralCollectorHandle {
  let pointerPoints: PointerSample[] = [];
  let lastSampleTime = 0;
  let downStart: number | null = null;
  let lastStopTime: number | null = null;
  let clickHolds: number[] = [];
  let preClickPauses: number[] = [];
  let wheelIntervals: number[] = [];
  let lastWheelTime: number | null = null;
  let activeDevice: DeviceClass = "mouse";
  let touchpadStickyUntil = 0;
  const keyTracker = new KeystrokeCadenceTracker();

  const updateDeviceClass = (pointerType: string, now: number) => {
    if (pointerType === "pen") {
      activeDevice = "pen";
      touchpadStickyUntil = 0;
    } else if (pointerType === "touch") {
      activeDevice = "touchpad";
      touchpadStickyUntil = now + TOUCHPAD_STICKY_MS;
    } else if (pointerType === "mouse") {
      // Windows WebView2 precision touchpads often emit pointerType="mouse"; respect sticky hysteresis.
      if (now >= touchpadStickyUntil) {
        activeDevice = "mouse";
      } else {
        activeDevice = "touchpad";
      }
    }
  };

  const onPointerMove = (ev: PointerEvent) => {
    if (opts.paused()) return;
    const now = performance.now();
    if (now - lastSampleTime < 16) return;
    lastSampleTime = now;

    updateDeviceClass(ev.pointerType, now);
    const diag = getNormalizationDiag();
    if (pointerPoints.length < 350) {
      pointerPoints.push({ nx: ev.clientX / diag, ny: ev.clientY / diag, t: now });
    }
    lastStopTime = now;
  };

  const onPointerDown = (ev: PointerEvent) => {
    if (opts.paused()) return;
    const now = performance.now();
    downStart = now;
    updateDeviceClass(ev.pointerType, now);
    if (lastStopTime !== null) {
      const pause = now - lastStopTime;
      if (pause >= 10 && pause <= 5000 && preClickPauses.length < 60) {
        preClickPauses.push(pause);
      }
    }
  };

  const onPointerUp = () => {
    if (opts.paused()) return;
    if (downStart !== null) {
      const hold = performance.now() - downStart;
      if (hold >= 5 && hold <= 1500 && clickHolds.length < 60) {
        clickHolds.push(hold);
      }
      downStart = null;
    }
  };

  const onWheel = (ev: WheelEvent) => {
    if (opts.paused()) return;
    const now = performance.now();
    // Fractional or horizontal precision wheel delta strongly signals laptop touchpad
    if (
      Math.abs(ev.deltaX) > 0 ||
      (Math.abs(ev.deltaY) > 0 && Math.abs(ev.deltaY) < 40) ||
      !Number.isInteger(ev.deltaY)
    ) {
      activeDevice = "touchpad";
      touchpadStickyUntil = now + TOUCHPAD_STICKY_MS;
    }
    if (lastWheelTime !== null) {
      const gap = now - lastWheelTime;
      if (gap >= 5 && gap <= 3000 && wheelIntervals.length < 60) {
        wheelIntervals.push(gap);
      }
    }
    lastWheelTime = now;
  };

  const onKeyDown = (ev: KeyboardEvent) => {
    if (ev.repeat) return;
    if (!opts.paused()) keyTracker.recordKeyDown();
  };

  const onKeyUp = () => {
    if (!opts.paused()) keyTracker.recordKeyUp();
  };

  const buildSnapshotAndClear = (): BehavioralWindowInput => {
    const pts = pointerPoints;
    const holds = clickHolds;
    const pauses = preClickPauses;
    const wheels = wheelIntervals;
    const keySamples = keyTracker.sampleCount();
    const keyCadence = keyTracker.summarizeAndReset();

    pointerPoints = [];
    clickHolds = [];
    preClickPauses = [];
    wheelIntervals = [];

    const velocities: number[] = [];
    const accels: number[] = [];
    const jerks: number[] = [];
    const headings: number[] = [];
    let totalArc = 0;
    let activeDtSum = 0;
    let jitterCount = 0;
    let turnCount = 0;
    let submovementChanges = 0;
    let prevAccelSigned = 0;

    for (let i = 1; i < pts.length; i++) {
      const dtSec = (pts[i].t - pts[i - 1].t) / 1000;
      if (dtSec <= 0.001 || dtSec > 0.5) continue;
      activeDtSum += dtSec;
      const dx = pts[i].nx - pts[i - 1].nx;
      const dy = pts[i].ny - pts[i - 1].ny;
      const dist = Math.hypot(dx, dy);
      totalArc += dist;
      if (dist < 0.0025) {
        jitterCount += 1;
      }
      const v = dist / dtSec;
      velocities.push(v);
      if (velocities.length >= 2) {
        const aSigned = (v - velocities[velocities.length - 2]) / dtSec;
        const aAbs = Math.abs(aSigned);
        accels.push(aAbs);
        if (accels.length >= 2) {
          jerks.push(Math.abs(aSigned - prevAccelSigned) / dtSec);
          // Zero-crossing of acceleration captures corrective aiming sub-movements (Fitts's Law).
          if ((aSigned > 0 && prevAccelSigned < 0) || (aSigned < 0 && prevAccelSigned > 0)) {
            submovementChanges += 1;
          }
        }
        prevAccelSigned = aSigned;
      }
      if (dist > 0.0005) {
        const angle = Math.atan2(dy, dx);
        if (headings.length > 0) {
          let diff = Math.abs(angle - headings[headings.length - 1]);
          if (diff > Math.PI) diff = 2 * Math.PI - diff;
          if (diff > (25 * Math.PI) / 180) {
            turnCount += 1;
          }
        }
        headings.push(angle);
      }
    }

    let straightness: number | undefined;
    let curvatureMax: number | undefined;
    if (pts.length >= 3 && totalArc > 0.008) {
      const p0 = pts[0];
      const pN = pts[pts.length - 1];
      const chordX = pN.nx - p0.nx;
      const chordY = pN.ny - p0.ny;
      const chordLen = Math.hypot(chordX, chordY);
      straightness = Math.min(1, Math.max(0, chordLen / totalArc));
      if (chordLen > 0.005) {
        let maxDev = 0;
        for (let i = 1; i < pts.length - 1; i++) {
          const area2 = Math.abs(
            chordX * (p0.ny - pts[i].ny) - (p0.nx - pts[i].nx) * chordY,
          );
          const perp = area2 / chordLen;
          if (perp > maxDev) maxDev = perp;
        }
        curvatureMax = Math.min(2, maxDev / chordLen);
      }
    }

    const activeDurationSec = Math.max(0.2, activeDtSum > 0 ? activeDtSum : 5.0);

    return {
      device_class: activeDevice,
      pointer_samples: pts.length,
      key_samples: keySamples,
      env_signature: computeEnvSignature(),
      vel_mean: velocities.length >= 3 ? trimmedMean(velocities) : undefined,
      vel_p90: velocities.length >= 3 ? percentile90(velocities) : undefined,
      accel_p90: accels.length >= 3 ? percentile90(accels) : undefined,
      straightness_mean: straightness,
      turn_rate_hz: pts.length >= 6 ? turnCount / activeDurationSec : undefined,
      micro_jitter_ratio: pts.length >= 6 ? jitterCount / pts.length : undefined,
      click_hold_mean_ms: holds.length >= 1 ? trimmedMean(holds) : undefined,
      click_hold_std_ms: holds.length >= 2 ? stddev(holds) : undefined,
      pre_click_pause_ms: pauses.length >= 1 ? trimmedMean(pauses) : undefined,
      scroll_cadence_ms: wheels.length >= 2 ? trimmedMean(wheels) : undefined,
      key_dwell_mean_ms: keyCadence?.dwell_mean_ms,
      key_dwell_std_ms: keyCadence?.dwell_std_ms,
      key_flight_mean_ms: keyCadence?.flight_mean_ms,
      key_flight_std_ms: keyCadence?.flight_std_ms,
      jerk_p90: jerks.length >= 3 ? percentile90(jerks) : undefined,
      curvature_max: curvatureMax,
      submovement_ratio: accels.length >= 4 ? submovementChanges / accels.length : undefined,
    };
  };

  const flushNow = () => {
    if (opts.paused()) return;
    const snap = buildSnapshotAndClear();
    if (snap.pointer_samples >= 6 || snap.key_samples >= 4) {
      callIpc("behavioral_ingest_window", { window: snap })
        .then(() => opts.onWindowProcessed?.())
        .catch(() => {});
    }
  };

  window.addEventListener("pointermove", onPointerMove, { passive: true });
  window.addEventListener("pointerdown", onPointerDown, { passive: true });
  window.addEventListener("pointerup", onPointerUp, { passive: true });
  window.addEventListener("wheel", onWheel, { passive: true });
  window.addEventListener("keydown", onKeyDown, { passive: true });
  window.addEventListener("keyup", onKeyUp, { passive: true });

  const timer = window.setInterval(flushNow, 5000);

  return {
    getSnapshot: buildSnapshotAndClear,
    flushNow,
    stop: () => {
      window.clearInterval(timer);
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("pointerup", onPointerUp);
      window.removeEventListener("wheel", onWheel);
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("keyup", onKeyUp);
      pointerPoints = [];
      clickHolds = [];
      preClickPauses = [];
      wheelIntervals = [];
      keyTracker.reset();
    },
  };
}
