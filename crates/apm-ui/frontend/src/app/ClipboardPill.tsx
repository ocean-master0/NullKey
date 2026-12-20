import React from "react";
import { X } from "@phosphor-icons/react";
import { callIpc, type ClipboardCountdownEvent } from "../lib/ipc";

export const ClipboardPill: React.FC<{ state: ClipboardCountdownEvent | null }> = ({ state }) => {
  if (!state || !state.active || state.remaining_seconds <= 0) return null;

  const r = 9;
  const circ = 2 * Math.PI * r;
  const pct = state.total_seconds > 0 ? state.remaining_seconds / state.total_seconds : 0;
  const offset = circ * (1 - pct);

  return (
    <div
      role="status"
      aria-live="polite"
      className="fixed bottom-10 right-4 z-40 flex items-center gap-3 rounded-[8px] bg-[var(--bg-elevated)] border border-[var(--border-hairline)] shadow-xl px-3.5 py-2"
    >
      <svg width="24" height="24" viewBox="0 0 24 24" className="shrink-0">
        <circle
          cx="12"
          cy="12"
          r={r}
          fill="none"
          stroke="var(--border-hairline)"
          strokeWidth="2.5"
        />
        <circle
          cx="12"
          cy="12"
          r={r}
          fill="none"
          stroke="var(--accent-primary)"
          strokeWidth="2.5"
          strokeLinecap="round"
          strokeDasharray={circ}
          strokeDashoffset={offset}
          transform="rotate(-90 12 12)"
        />
      </svg>
      <div className="text-[12px]">
        <span className="text-[var(--text-primary)] font-medium">{state.label} copied</span>
        <span className="text-[var(--text-secondary)]">
          {" "}
          · Clearing in{" "}
          <span className="font-secret text-[var(--accent-primary)]">
            {state.remaining_seconds}s
          </span>
        </span>
      </div>
      <button
        type="button"
        onClick={() => callIpc("settings_clear_clipboard_now")}
        className="ml-1 inline-flex items-center gap-1 rounded-[6px] border border-[var(--border-hairline)] px-2 py-0.5 text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] cursor-pointer"
      >
        <X size={12} />
        Clear Now
      </button>
    </div>
  );
};
