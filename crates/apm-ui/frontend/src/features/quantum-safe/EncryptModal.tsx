import React, { useEffect, useState } from "react";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import { FilePlus, FolderPlus, ShieldWarning, X } from "@phosphor-icons/react";
import { Button, FieldLabel } from "../../components/UiPrimitives";
import { callIpc, type SourceDeleteMode } from "../../lib/ipc";
import { formatSafeBytes } from "./safeHelpers";

interface EncryptModalProps {
  open: boolean;
  safePath: string;
  initialMode: "files" | "folder";
  onClose: () => void;
  onStart: (sources: string[], deleteMode: SourceDeleteMode) => void;
}

export const EncryptModal: React.FC<EncryptModalProps> = ({
  open,
  safePath,
  initialMode,
  onClose,
  onStart,
}) => {
  const [sources, setSources] = useState<string[]>([]);
  const [deleteMode, setDeleteMode] = useState<SourceDeleteMode>("keep");
  const [confirmedDelete, setConfirmedDelete] = useState(false);
  const [freeBytes, setFreeBytes] = useState<number | null>(null);

  useEffect(() => {
    if (!open) {
      setSources([]);
      setDeleteMode("keep");
      setConfirmedDelete(false);
      return;
    }
    callIpc<number>("qsafe_free_space", { path: safePath })
      .then((n) => setFreeBytes(n))
      .catch(() => setFreeBytes(null));
  }, [open, safePath]);

  if (!open) return null;

  const pickFiles = async () => {
    const picked = await openDialog({
      multiple: true,
      directory: false,
      title: "Select Files to Encrypt into Quantum Safe",
    });
    if (Array.isArray(picked)) setSources(picked);
    else if (typeof picked === "string") setSources([picked]);
  };

  const pickFolder = async () => {
    const picked = await openDialog({
      multiple: false,
      directory: true,
      title: "Select Entire Folder to Encrypt into Quantum Safe",
    });
    if (typeof picked === "string") setSources([picked]);
  };

  const canSubmit =
    sources.length > 0 && (deleteMode === "keep" || confirmedDelete);

  return (
    <div className="fixed inset-0 z-50 bg-black/65 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="w-full max-w-lg rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-5 space-y-4 shadow-2xl">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-[15px] font-semibold text-[var(--text-primary)]">
            Encrypt {initialMode === "folder" ? "Folder" : "Files"} into Quantum Safe
          </h3>
          <button
            type="button"
            onClick={onClose}
            className="p-1 rounded text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <X size={16} />
          </button>
        </div>

        <div className="flex items-center gap-2">
          <Button size="sm" variant="secondary" onClick={pickFiles}>
            <FilePlus size={14} /> Pick Files (Any Format)
          </Button>
          <Button size="sm" variant="secondary" onClick={pickFolder}>
            <FolderPlus size={14} /> Pick Entire Folder
          </Button>
          {freeBytes !== null && (
            <span className="ml-auto text-[11px] font-secret text-[var(--text-muted)]">
              Free: {formatSafeBytes(freeBytes)}
            </span>
          )}
        </div>

        <div className="max-h-[140px] overflow-y-auto rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-2.5 text-[11.5px] font-secret space-y-1">
          {sources.length === 0 ? (
            <div className="text-[var(--text-muted)] font-sans py-3 text-center">
              Select video, audio, PDF, images, `.key`, `.jks`, documents, or an entire folder.
            </div>
          ) : (
            sources.map((s) => (
              <div key={s} className="truncate text-[var(--text-primary)]" title={s}>
                {s}
              </div>
            ))
          )}
        </div>

        <div className="space-y-2">
          <FieldLabel htmlFor="qsafe-del-mode">Original Source Handling (After SHA-256 Verify)</FieldLabel>
          <select
            id="qsafe-del-mode"
            value={deleteMode}
            onChange={(e) => {
              setDeleteMode(e.target.value as SourceDeleteMode);
              setConfirmedDelete(false);
            }}
            className="w-full rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-2 text-[12.5px] text-[var(--text-primary)]"
          >
            <option value="keep">Keep original files intact (Recommended default)</option>
            <option value="standard_delete">Delete original after verified encryption (Fast)</option>
            <option value="multi_pass_shred">Multi-pass shred original after verified encryption (HDD best)</option>
          </select>

          {deleteMode !== "keep" && (
            <div className="rounded-[8px] border border-amber-500/35 bg-amber-500/10 p-3 space-y-2 text-[11.5px] text-[var(--text-secondary)]">
              <div className="flex items-start gap-2">
                <ShieldWarning size={16} className="text-[var(--warning)] shrink-0 mt-0.5" />
                <span>
                  Originals are deleted <strong>only after</strong> full AEAD &amp; SHA-256 read-back
                  verification succeeds. On SSD/NVMe drives, wear-leveling limits software overwrite
                  guarantees — keep BitLocker enabled and let TRIM run.
                </span>
              </div>
              <label className="flex items-center gap-2 cursor-pointer text-[var(--text-primary)]">
                <input
                  type="checkbox"
                  className="accent-[var(--warning)]"
                  checked={confirmedDelete}
                  onChange={(e) => setConfirmedDelete(e.target.checked)}
                />
                <span>I understand permanent deletion cannot be undone</span>
              </label>
            </div>
          )}
        </div>

        <div className="flex justify-end gap-2 pt-1">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!canSubmit}
            onClick={() => {
              onStart(sources, deleteMode);
              onClose();
            }}
          >
            Start Encrypt &amp; Verify
          </Button>
        </div>
      </div>
    </div>
  );
};
