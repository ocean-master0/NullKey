export const MIN_SHARE_EXPIRY_SECS = 60;
export const MAX_SHARE_EXPIRY_SECS = 86_400;

export function formatShareDuration(totalSeconds: number): string {
  const clamped = Math.max(0, Math.floor(totalSeconds));
  const h = Math.floor(clamped / 3600);
  const m = Math.floor((clamped % 3600) / 60);
  const s = clamped % 60;
  const pad = (n: number) => String(n).padStart(2, "0");
  return h > 0 ? `${pad(h)}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
}

export function computeExpirySeconds(value: number, unit: "minutes" | "hours"): number | null {
  if (!Number.isFinite(value) || value <= 0) return null;
  const raw = Math.round(unit === "hours" ? value * 3600 : value * 60);
  if (raw < MIN_SHARE_EXPIRY_SECS || raw > MAX_SHARE_EXPIRY_SECS) return null;
  return raw;
}

export function formatUnixShort(unixSecs: number | null | undefined): string {
  if (!unixSecs) return "—";
  try {
    return new Date(unixSecs * 1000).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return "—";
  }
}
