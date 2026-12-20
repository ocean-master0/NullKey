import React, { useEffect, useState } from "react";
import { Fingerprint, Lock, ShieldWarning } from "@phosphor-icons/react";
import { Button, FieldLabel, TextInput } from "./UiPrimitives";
import {
  callIpc,
  parseIpcError,
  type BehavioralStepUpEvent,
  type BehavioralWindowInput,
  type HardwareSlotSummary,
} from "../lib/ipc";

interface BehavioralStepUpModalProps {
  event: BehavioralStepUpEvent | null;
  getRecentWindow: () => BehavioralWindowInput | null;
  onCleared: () => void;
  onForceLock: () => void;
}

export const BehavioralStepUpModal: React.FC<BehavioralStepUpModalProps> = ({
  event,
  getRecentWindow,
  onCleared,
  onForceLock,
}) => {
  const [credential, setCredential] = useState("");
  const [remaining, setRemaining] = useState(15);
  const [busy, setBusy] = useState(false);
  const [hwBusy, setHwBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [updateBaseline, setUpdateBaseline] = useState(false);
  const [hwSlots, setHwSlots] = useState<HardwareSlotSummary[]>([]);

  useEffect(() => {
    if (!event) {
      setCredential("");
      setError(null);
      setUpdateBaseline(false);
      setHwSlots([]);
      return;
    }
    setRemaining(event.remaining_seconds || 15);
    callIpc<HardwareSlotSummary[]>("behavioral_stepup_hw_slots")
      .then((slots) => setHwSlots(slots))
      .catch(() => setHwSlots([]));

    const id = window.setInterval(() => {
      setRemaining((s) => Math.max(0, s - 1));
    }, 1000);
    return () => window.clearInterval(id);
  }, [event]);

  if (!event) return null;

  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!credential.trim() || busy || hwBusy) return;
    setBusy(true);
    setError(null);
    try {
      await callIpc("behavioral_verify_stepup", {
        credential,
        recentWindow: updateBaseline ? getRecentWindow() : null,
        updateBaseline,
      });
      setCredential("");
      onCleared();
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleWindowsHello = async (slotId: string) => {
    if (busy || hwBusy) return;
    setHwBusy(true);
    setError(null);
    try {
      await callIpc("behavioral_verify_stepup_hardware", {
        slotId,
        recentWindow: updateBaseline ? getRecentWindow() : null,
        updateBaseline,
      });
      onCleared();
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      setHwBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="w-full max-w-md rounded-[12px] border border-amber-500/40 bg-[var(--bg-surface)] p-6 shadow-2xl space-y-4">
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-[10px] bg-amber-500/15 border border-amber-500/35 flex items-center justify-center shrink-0">
            <ShieldWarning size={22} className="text-[var(--warning)]" />
          </div>
          <div className="flex-1 min-w-0">
            <h3 className="text-[15px] font-semibold text-[var(--text-primary)]">
              Behavioral Verification Required
            </h3>
            <p className="text-[12.5px] text-[var(--text-secondary)] mt-0.5">{event.reason}</p>
          </div>
          <span className="font-secret text-[13px] font-semibold px-2 py-0.5 rounded bg-amber-500/15 text-[var(--warning)]">
            {remaining}s
          </span>
        </div>

        <div className="h-1.5 w-full rounded-full bg-[var(--bg-canvas)] overflow-hidden">
          <div
            className="h-full bg-[var(--warning)] transition-all duration-1000 linear"
            style={{ width: `${Math.min(100, (remaining / 15) * 100)}%` }}
          />
        </div>

        {error && (
          <div className="rounded-[6px] border border-red-500/25 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)]">
            {error}
          </div>
        )}

        {hwSlots.length > 0 && (
          <div className="space-y-2">
            <Button
              type="button"
              variant="secondary"
              className="w-full justify-center border-emerald-500/35"
              disabled={busy || hwBusy}
              onClick={() => handleWindowsHello(hwSlots[0].id)}
            >
              <Fingerprint size={16} className="text-[var(--accent-primary)]" />
              {hwBusy ? "Waiting for Windows Hello…" : `Verify with ${hwSlots[0].label}`}
            </Button>
            <div className="flex items-center gap-2 text-[11px] text-[var(--text-muted)]">
              <span className="flex-1 h-px bg-[var(--border-hairline)]" />
              <span>or verify manually</span>
              <span className="flex-1 h-px bg-[var(--border-hairline)]" />
            </div>
          </div>
        )}

        <form onSubmit={handleVerify} className="space-y-3">
          <div>
            <FieldLabel htmlFor="stepup-cred">Master Password or 6-Digit 2FA Code</FieldLabel>
            <TextInput
              id="stepup-cred"
              type="password"
              autoFocus={hwSlots.length === 0}
              className="font-secret"
              value={credential}
              onChange={(e) => setCredential(e.target.value)}
              placeholder="Confirm identity to keep vault unlocked"
            />
          </div>

          <label className="flex items-center gap-2 text-[12px] text-[var(--text-secondary)] cursor-pointer select-none">
            <input
              type="checkbox"
              className="accent-[var(--accent-primary)]"
              checked={updateBaseline}
              onChange={(e) => setUpdateBaseline(e.target.checked)}
            />
            <span>Trust this new mouse / touchpad (update baseline)</span>
          </label>

          <div className="flex items-center justify-between gap-2 pt-1">
            <Button type="button" variant="ghost" onClick={onForceLock}>
              <Lock size={14} />
              Lock Now
            </Button>
            <Button type="submit" variant="primary" disabled={busy || hwBusy || !credential.trim()}>
              {busy ? "Verifying…" : "Yes, It's Me (Verify)"}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
};
