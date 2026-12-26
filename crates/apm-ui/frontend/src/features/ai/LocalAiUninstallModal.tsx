import React from "react";
import { ShieldCheck, Trash, WarningCircle } from "@phosphor-icons/react";
import { Button, Modal } from "../../components/UiPrimitives";
import type { LlamaEngineStatus } from "../../lib/ipc";

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(0)} KB`;
  }
  return `${bytes} B`;
}

interface LocalAiUninstallModalProps {
  open: boolean;
  busy: boolean;
  status: LlamaEngineStatus | null;
  onClose: () => void;
  onConfirm: () => void;
}

export const LocalAiUninstallModal: React.FC<LocalAiUninstallModalProps> = ({
  open,
  busy,
  status,
  onClose,
  onConfirm,
}) => {
  if (!status) return null;

  const stagingBytes = Math.max(0, status.disk_used_bytes - status.engine_bytes - status.models_bytes);

  return (
    <Modal
      open={open}
      onClose={() => {
        if (!busy) onClose();
      }}
      title="Clean Uninstall Local AI (Engine & Models)"
      maxWidthClass="max-w-md"
    >
      <div className="space-y-4 text-[13px] text-[var(--text-secondary)]">
        <div className="flex items-start gap-3 rounded-[8px] border border-red-500/25 bg-red-500/10 p-3 text-[var(--text-primary)]">
          <WarningCircle size={20} className="shrink-0 mt-0.5 text-[var(--danger)]" />
          <div className="space-y-1">
            <div className="font-semibold text-[13px]">
              This will permanently remove the local AI engine and all downloaded model files.
            </div>
            <div className="text-[12px] text-[var(--text-secondary)]">
              NullKey will stop any running <code>llama-server.exe</code> process first, verify the
              folder ownership marker, and free disk space immediately.
            </div>
          </div>
        </div>

        <div className="rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5 space-y-2">
          <div className="flex items-start justify-between gap-2">
            <span className="text-[11.5px] uppercase tracking-wider text-[var(--text-muted)]">
              Storage Path
            </span>
            <span className="font-secret text-[12px] text-[var(--text-primary)] text-right break-all selectable">
              {status.root_dir}
            </span>
          </div>
          <div className="h-px bg-[var(--border-hairline)]" />
          <div className="space-y-1.5 text-[12.5px]">
            <div className="flex items-center justify-between">
              <span>Engine folder (<code>engine\</code>)</span>
              <span className="font-medium text-[var(--text-primary)]">
                {formatBytes(status.engine_bytes)}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span>Models folder (<code>models\</code>)</span>
              <span className="font-medium text-[var(--text-primary)]">
                {formatBytes(status.models_bytes)}
              </span>
            </div>
            {stagingBytes > 0 && (
              <div className="flex items-center justify-between">
                <span>Temporary staging (<code>.staging\</code>)</span>
                <span className="font-medium text-[var(--text-primary)]">
                  {formatBytes(stagingBytes)}
                </span>
              </div>
            )}
            <div className="h-px bg-[var(--border-hairline)]" />
            <div className="flex items-center justify-between text-[13px] font-semibold text-[var(--text-primary)]">
              <span>Total Disk Space Freed</span>
              <span className="text-[var(--accent-primary)]">
                {formatBytes(status.disk_used_bytes)}
              </span>
            </div>
          </div>
        </div>

        <div className="flex items-start gap-2.5 rounded-[8px] border border-emerald-500/25 bg-emerald-500/10 p-3 text-[12px] text-[var(--accent-primary)]">
          <ShieldCheck size={18} className="shrink-0 mt-0.5" />
          <div>
            <strong>Vault-safe guarantee:</strong> Your encrypted passwords, notes, TOTP secrets,
            backup codes, and Quantum Safe files will <strong>NOT</strong> be touched. NullKey will
            seamlessly fall back to offline deterministic security checks.
          </div>
        </div>

        <div className="flex items-center justify-end gap-2 pt-2 border-t border-[var(--border-hairline)]">
          <Button variant="secondary" disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="danger"
            disabled={busy || Boolean(status.installing)}
            onClick={onConfirm}
          >
            <Trash size={15} />
            {busy ? "Uninstalling…" : "Confirm Clean Uninstall (Engine & Models)"}
          </Button>
        </div>
      </div>
    </Modal>
  );
};
