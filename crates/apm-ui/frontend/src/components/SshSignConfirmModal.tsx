import React, { useEffect, useState } from "react";
import { Key, ShieldWarning } from "@phosphor-icons/react";
import { Badge, Button } from "./UiPrimitives";
import { callIpc, type SshSignRequestEvent } from "../lib/ipc";

interface SshSignConfirmModalProps {
  request: SshSignRequestEvent | null;
  onResolved: () => void;
}

export const SshSignConfirmModal: React.FC<SshSignConfirmModalProps> = ({
  request,
  onResolved,
}) => {
  const [secondsLeft, setSecondsLeft] = useState(30);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!request) return;
    setSecondsLeft(request.timeout_seconds || 30);
    setBusy(false);
    const id = window.setInterval(() => {
      setSecondsLeft((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(id);
  }, [request]);

  if (!request) return null;

  const respond = async (approved: boolean) => {
    if (busy) return;
    setBusy(true);
    try {
      await callIpc<boolean>("ssh_agent_respond_confirm", {
        requestId: request.request_id,
        approved,
      });
    } catch {
      // Ignore expired/disconnected request errors; close modal cleanly.
    } finally {
      setBusy(false);
      onResolved();
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="ssh-sign-confirm-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 px-4"
    >
      <div className="w-full max-w-[460px] rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-5 shadow-2xl space-y-4">
        <div className="flex items-start justify-between gap-3 border-b border-[var(--border-hairline)] pb-3">
          <div className="flex items-center gap-2.5">
            <ShieldWarning size={22} className="text-amber-400 shrink-0" />
            <div>
              <h3 id="ssh-sign-confirm-title" className="text-[15px] font-semibold text-[var(--text-primary)]">
                Approve SSH Signature Request
              </h3>
              <p className="text-[12px] text-[var(--text-secondary)]">
                An external process requested a signature from an unlocked NullKey SSH key.
              </p>
            </div>
          </div>
          <Badge tone={secondsLeft <= 8 ? "danger" : "warning"}>{secondsLeft}s</Badge>
        </div>

        <div className="rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5 space-y-2 text-[12.5px]">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[var(--text-secondary)] flex items-center gap-1.5">
              <Key size={14} className="text-[var(--accent-primary)]" />
              Vault Key
            </span>
            <span className="font-medium text-[var(--text-primary)] truncate">{request.key_label}</span>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-[var(--text-secondary)]">Algorithm</span>
            <span className="font-secret text-[var(--text-primary)]">{request.algorithm}</span>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-[var(--text-secondary)]">Fingerprint</span>
            <span className="font-secret text-[11.5px] text-[var(--text-primary)] truncate max-w-[260px]">
              {request.fingerprint_sha256}
            </span>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-[var(--text-secondary)]">Caller Process</span>
            <span className="font-secret text-[var(--text-primary)]">
              {request.caller_process ?? "Unknown client"}
              {request.caller_pid !== null ? ` (PID ${request.caller_pid})` : ""}
            </span>
          </div>
        </div>

        <div className="flex justify-end gap-2 pt-1">
          <Button variant="secondary" onClick={() => respond(false)} disabled={busy}>
            Deny
          </Button>
          <Button variant="primary" onClick={() => respond(true)} disabled={busy}>
            Approve Signature
          </Button>
        </div>
      </div>
    </div>
  );
};
