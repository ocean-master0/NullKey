import React, { useEffect, useState } from "react";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import { Export, FolderOpen, X } from "@phosphor-icons/react";
import { Button, FieldLabel, TextInput } from "../../components/UiPrimitives";
import type { ExportCollisionPolicy } from "../../lib/ipc";

interface ExportModalProps {
  open: boolean;
  itemCount: number;
  onClose: () => void;
  onExport: (destDir: string, collision: ExportCollisionPolicy) => void;
}

export const ExportModal: React.FC<ExportModalProps> = ({
  open,
  itemCount,
  onClose,
  onExport,
}) => {
  const [destDir, setDestDir] = useState("");
  const [collision, setCollision] = useState<ExportCollisionPolicy>("rename");

  useEffect(() => {
    if (!open) {
      setDestDir("");
      setCollision("rename");
    }
  }, [open]);

  if (!open) return null;

  const pickDest = async () => {
    const picked = await openDialog({
      directory: true,
      multiple: false,
      title: "Select Destination Folder for Decrypted Export",
    });
    if (typeof picked === "string") setDestDir(picked);
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/65 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="w-full max-w-md rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-5 space-y-4 shadow-2xl">
        <div className="flex items-center justify-between">
          <h3 className="text-[15px] font-semibold text-[var(--text-primary)]">
            Decrypt &amp; Export ({itemCount === 0 ? "Entire Safe" : `${itemCount} selected`})
          </h3>
          <button
            type="button"
            onClick={onClose}
            className="p-1 rounded text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <X size={16} />
          </button>
        </div>

        <div>
          <FieldLabel htmlFor="qsafe-exp-dest">Destination Folder (Any Drive)</FieldLabel>
          <div className="flex gap-2">
            <TextInput
              id="qsafe-exp-dest"
              className="font-secret flex-1"
              value={destDir}
              onChange={(e) => setDestDir(e.target.value)}
              placeholder="D:\RestoredFiles"
            />
            <Button type="button" variant="secondary" onClick={pickDest}>
              <FolderOpen size={15} />
            </Button>
          </div>
        </div>

        <div>
          <FieldLabel htmlFor="qsafe-collision">If File Already Exists</FieldLabel>
          <select
            id="qsafe-collision"
            value={collision}
            onChange={(e) => setCollision(e.target.value as ExportCollisionPolicy)}
            className="w-full rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-2 text-[12.5px] text-[var(--text-primary)]"
          >
            <option value="rename">Auto-rename (recommended — keeps both)</option>
            <option value="skip">Skip existing file</option>
            <option value="overwrite">Overwrite existing file</option>
          </select>
        </div>

        <p className="text-[11.5px] text-[var(--text-secondary)]">
          Every exported chunk is SHA-256 verified before moving into place. Sensitive extensions
          (`.key`, `.pem`, `.jks`, `.pfx`) receive owner-only permissions.
        </p>

        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!destDir.trim()}
            onClick={() => {
              onExport(destDir.trim(), collision);
              onClose();
            }}
          >
            <Export size={14} />
            Export Plaintext
          </Button>
        </div>
      </div>
    </div>
  );
};
