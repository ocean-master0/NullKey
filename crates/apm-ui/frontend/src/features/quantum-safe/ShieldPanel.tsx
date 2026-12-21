import React, { useEffect, useState } from "react";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import {
  ArrowsClockwise,
  Eject,
  FolderOpen,
  ShieldCheck,
  ShieldWarning,
  Trash,
  X,
} from "@phosphor-icons/react";
import { Badge, Button, FieldLabel, TextInput } from "../../components/UiPrimitives";
import {
  callIpc,
  parseIpcError,
  type SafeIntegrityReport,
  type SafeRegistryItemView,
  type SafeTamperEvent,
} from "../../lib/ipc";

interface ShieldPanelProps {
  open: boolean;
  safe: SafeRegistryItemView;
  tamperEvents: SafeTamperEvent[];
  onClose: () => void;
  onUpdated: () => void;
  onEjected: () => void;
  onRemoved: () => void;
  onAlertsCleared: () => void;
}

export const ShieldPanel: React.FC<ShieldPanelProps> = ({
  open,
  safe,
  tamperEvents,
  onClose,
  onUpdated,
  onEjected,
  onRemoved,
  onAlertsCleared,
}) => {
  const [monitorOn, setMonitorOn] = useState(safe.monitor_enabled);
  const [handleLockOn, setHandleLockOn] = useState(safe.handle_lock_enabled);
  const [aclOn, setAclOn] = useState(safe.ntfs_acl_shield);
  const [noCopyDefault, setNoCopyDefault] = useState(safe.protected_view_default);
  const [mirrorPath, setMirrorPath] = useState(safe.mirror_path ?? "");
  const [report, setReport] = useState<SafeIntegrityReport | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirmDetach, setConfirmDetach] = useState(false);

  // Sync local form controls whenever the panel opens or the user switches Safes.
  useEffect(() => {
    if (!open) return;
    setMonitorOn(safe.monitor_enabled);
    setHandleLockOn(safe.handle_lock_enabled);
    setAclOn(safe.ntfs_acl_shield);
    setNoCopyDefault(safe.protected_view_default);
    setMirrorPath(safe.mirror_path ?? "");
    setReport(null);
    setMsg(null);
    setErr(null);
    setConfirmDetach(false);
  }, [
    open,
    safe.safe_id,
    safe.monitor_enabled,
    safe.handle_lock_enabled,
    safe.ntfs_acl_shield,
    safe.protected_view_default,
    safe.mirror_path,
  ]);

  if (!open) return null;

  const pickMirror = async () => {
    const picked = await openDialog({
      directory: true,
      multiple: false,
      title: "Select Shadow Mirror Backup Folder",
    });
    if (typeof picked === "string") setMirrorPath(picked);
  };

  const handleSaveShield = async () => {
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      await callIpc("qsafe_update_shield", {
        safeId: safe.safe_id,
        monitorEnabled: monitorOn,
        handleLockEnabled: handleLockOn,
        ntfsAclShield: aclOn,
        protectedViewDefault: noCopyDefault,
        mirrorPath: mirrorPath.trim() || null,
      });
      setMsg("Shield settings updated.");
      onUpdated();
    } catch (e) {
      setErr(parseIpcError(e).message);
    } finally {
      setBusy(false);
    }
  };

  const handleVerify = async (deepCheck: boolean) => {
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const rep = await callIpc<SafeIntegrityReport>("qsafe_verify_integrity", {
        safeId: safe.safe_id,
        deepCheck,
      });
      setReport(rep);
      setMsg(rep.ok ? "Integrity verified cleanly." : "Integrity issues detected!");
    } catch (e) {
      setErr(parseIpcError(e).message);
    } finally {
      setBusy(false);
    }
  };

  const handleMirrorAction = async (kind: "sync" | "restore") => {
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const count = await callIpc<number>(
        kind === "sync" ? "qsafe_sync_mirror" : "qsafe_restore_mirror",
        { safeId: safe.safe_id },
      );
      setMsg(
        kind === "sync"
          ? `Synced ${count} encrypted file(s) to Shadow Mirror.`
          : `Restored ${count} encrypted file(s) from Shadow Mirror.`,
      );
      onUpdated();
    } catch (e) {
      setErr(parseIpcError(e).message);
    } finally {
      setBusy(false);
    }
  };

  const handleEject = async () => {
    setBusy(true);
    try {
      await callIpc("qsafe_prepare_eject", { safeId: safe.safe_id });
      onEjected();
      onClose();
    } catch (e) {
      setErr(parseIpcError(e).message);
    } finally {
      setBusy(false);
    }
  };

  const handleRemoveFromRegistry = async () => {
    setBusy(true);
    setErr(null);
    try {
      await callIpc("qsafe_remove_from_registry", { safeId: safe.safe_id });
      setConfirmDetach(false);
      onRemoved();
      onClose();
    } catch (e) {
      setErr(parseIpcError(e).message);
    } finally {
      setBusy(false);
    }
  };

  const handleClearTamperEvents = async () => {
    setBusy(true);
    setErr(null);
    try {
      await callIpc("qsafe_clear_tamper_events", { safeId: safe.safe_id });
      onAlertsCleared();
      setMsg("Tamper alerts cleared.");
    } catch (e) {
      setErr(parseIpcError(e).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/65 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="w-full max-w-xl max-h-[88vh] overflow-y-auto rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-5 space-y-4 shadow-2xl">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            {tamperEvents.length > 0 ? (
              <ShieldWarning size={19} className="text-[var(--danger)]" />
            ) : (
              <ShieldCheck size={19} className="text-[var(--accent-primary)]" />
            )}
            <h3 className="text-[15px] font-semibold text-[var(--text-primary)]">
              Tamper Monitor &amp; Delete/Copy Shield
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1 rounded text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <X size={16} />
          </button>
        </div>

        {msg && (
          <div className="rounded-[6px] border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-[12px] text-[var(--accent-primary)]">
            {msg}
          </div>
        )}
        {err && (
          <div className="rounded-[6px] border border-red-500/30 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)]">
            {err}
          </div>
        )}

        <div className="space-y-2.5 text-[12.5px] text-[var(--text-primary)]">
          <label className="flex items-start gap-2.5 cursor-pointer">
            <input
              type="checkbox"
              className="mt-1 accent-[var(--accent-primary)]"
              checked={monitorOn}
              onChange={(e) => setMonitorOn(e.target.checked)}
            />
            <span>
              <strong>Real-Time Tamper Monitor</strong>
              <span className="block text-[11.5px] text-[var(--text-secondary)]">
                Watches header, manifest, and encrypted blobs every 2s. Locks Safe &amp; alerts on
                external delete, modify, or file injection.
              </span>
            </span>
          </label>

          <label className="flex items-start gap-2.5 cursor-pointer">
            <input
              type="checkbox"
              className="mt-1 accent-[var(--accent-primary)]"
              checked={handleLockOn}
              onChange={(e) => setHandleLockOn(e.target.checked)}
            />
            <span>
              <strong>Active Delete/Move Handle Lock (While NullKey Runs)</strong>
              <span className="block text-[11.5px] text-[var(--text-secondary)]">
                Blocks standard Windows Explorer delete/rename/overwrite while NullKey is open.
              </span>
            </span>
          </label>

          <label className="flex items-start gap-2.5 cursor-pointer">
            <input
              type="checkbox"
              className="mt-1 accent-[var(--accent-primary)]"
              checked={aclOn}
              onChange={(e) => setAclOn(e.target.checked)}
            />
            <span>
              <strong>NTFS Hardened ACL Shield (Even When Closed)</strong>
              <span className="block text-[11.5px] text-[var(--text-secondary)]">
                Adds explicit Windows DENY Delete/DeleteChild ACE for non-admin processes. Disable
                before removing the Safe folder manually.
              </span>
            </span>
          </label>

          <label className="flex items-start gap-2.5 cursor-pointer">
            <input
              type="checkbox"
              className="mt-1 accent-[var(--accent-primary)]"
              checked={noCopyDefault}
              onChange={(e) => setNoCopyDefault(e.target.checked)}
            />
            <span>
              <strong>Protected View (No-Copy) by Default for New Files</strong>
              <span className="block text-[11.5px] text-[var(--text-secondary)]">
                Disables selection, right-click, Ctrl+C/S/P inside in-app previews.
              </span>
            </span>
          </label>
        </div>

        <div className="space-y-2 pt-1">
          <FieldLabel htmlFor="qsafe-shield-mirror">Shadow Mirror Backup Folder (Auto-Heal)</FieldLabel>
          <div className="flex gap-2">
            <TextInput
              id="qsafe-shield-mirror"
              className="font-secret flex-1"
              value={mirrorPath}
              onChange={(e) => setMirrorPath(e.target.value)}
              placeholder="Optional secondary folder on another drive"
            />
            <Button type="button" variant="secondary" onClick={pickMirror}>
              <FolderOpen size={15} />
            </Button>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="primary" disabled={busy} onClick={handleSaveShield}>
              Save Shield Settings
            </Button>
            {safe.mirror_path && (
              <>
                <Button size="sm" variant="secondary" disabled={busy} onClick={() => handleMirrorAction("sync")}>
                  <ArrowsClockwise size={13} /> Sync Mirror
                </Button>
                <Button size="sm" variant="secondary" disabled={busy} onClick={() => handleMirrorAction("restore")}>
                  Auto-Heal from Mirror
                </Button>
              </>
            )}
          </div>
        </div>

        <div className="pt-2 border-t border-[var(--border-hairline)] space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[12.5px] font-semibold text-[var(--text-primary)]">
              Integrity Check &amp; USB Eject
            </span>
            <div className="flex gap-2">
              <Button size="sm" variant="secondary" disabled={busy || !safe.unlocked} onClick={() => handleVerify(false)}>
                Quick Verify
              </Button>
              <Button size="sm" variant="secondary" disabled={busy || !safe.unlocked} onClick={() => handleVerify(true)}>
                Deep AEAD Verify
              </Button>
              <Button size="sm" variant="ghost" disabled={busy} onClick={handleEject}>
                <Eject size={13} /> Release for USB Eject
              </Button>
              <Button
                size="sm"
                variant="ghost"
                disabled={busy}
                onClick={() => setConfirmDetach(true)}
              >
                <Trash size={13} className="text-[var(--danger)]" /> Detach Safe
              </Button>
            </div>
          </div>

          {confirmDetach && (
            <div className="rounded-[8px] border border-red-500/35 bg-red-500/10 p-3 space-y-2 text-[12px]">
              <div className="text-[var(--text-primary)]">
                Detach <strong>{safe.label}</strong> from NullKey&apos;s list? Encrypted files on
                disk (<span className="font-secret">{safe.path}</span>) will <strong>NOT</strong> be
                deleted — you can re-attach them later via <em>Open Existing Safe</em>.
              </div>
              <div className="flex justify-end gap-2">
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={busy}
                  onClick={() => setConfirmDetach(false)}
                >
                  Cancel
                </Button>
                <Button
                  size="sm"
                  variant="primary"
                  disabled={busy}
                  onClick={handleRemoveFromRegistry}
                >
                  Confirm Detach
                </Button>
              </div>
            </div>
          )}

          {report && (
            <div className="rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3 text-[11.5px] space-y-1">
              <div className="flex items-center gap-2">
                <Badge tone={report.ok ? "emerald" : "danger"}>{report.ok ? "HEALTHY" : "TAMPERED"}</Badge>
                <span className="font-secret text-[var(--text-muted)]">
                  seq #{report.manifest_seq} · {report.checked_entries} file(s)
                </span>
              </div>
              {report.anchor_rollback_detected && (
                <div className="text-[var(--danger)]">Rollback detected against Vault Anchor!</div>
              )}
              {report.missing_blobs.length > 0 && (
                <div className="text-[var(--danger)]">Missing: {report.missing_blobs.join(", ")}</div>
              )}
              {report.unexpected_files.length > 0 && (
                <div className="text-[var(--warning)]">
                  Unexpected files: {report.unexpected_files.join(", ")}
                </div>
              )}
              {report.corrupted_blobs.length > 0 && (
                <div className="text-[var(--danger)]">Corrupted: {report.corrupted_blobs.join(", ")}</div>
              )}
            </div>
          )}

          {tamperEvents.length > 0 && (
            <div className="rounded-[6px] border border-red-500/30 bg-red-500/5 p-2.5 space-y-2 text-[11px]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-[var(--danger)]">
                  Tamper Events ({tamperEvents.length})
                </span>
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleClearTamperEvents}
                  className="text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] underline cursor-pointer disabled:opacity-50"
                >
                  Clear Alerts
                </button>
              </div>
              <div className="max-h-[140px] overflow-y-auto space-y-1">
                {tamperEvents.map((ev, i) => (
                  <div key={`${ev.timestamp_unix}-${i}`} className="text-[var(--danger)]">
                    [{ev.kind.toUpperCase()}] {ev.target} — {ev.detail}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <p className="text-[11px] text-[var(--text-muted)]">
          User-mode protection stops casual deletion, Explorer tampering, and offline attacks (via
          Dual-Lock PQ encryption). Physical drive theft or elevated Administrators require OS
          kernel drivers / BitLocker.
        </p>
      </div>
    </div>
  );
};
