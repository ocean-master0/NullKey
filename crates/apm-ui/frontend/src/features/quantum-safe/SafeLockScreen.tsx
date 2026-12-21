import React, { useEffect, useState } from "react";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import { FolderOpen, Lock, Plus, ShieldCheck } from "@phosphor-icons/react";
import { Badge, Button, FieldLabel, TextInput } from "../../components/UiPrimitives";
import {
  callIpc,
  parseIpcError,
  type SafeProtectionMode,
  type SafeRegistryItemView,
  type SafeUnlockResponse,
} from "../../lib/ipc";
import { safeModeLabel } from "./safeHelpers";

interface SafeLockScreenProps {
  selectedSafe: SafeRegistryItemView | null;
  onUnlocked: (resp: SafeUnlockResponse) => void;
  onRegistryChanged: (selectSafeId?: string) => void;
}

export const SafeLockScreen: React.FC<SafeLockScreenProps> = ({
  selectedSafe,
  onUnlocked,
  onRegistryChanged,
}) => {
  const [panel, setPanel] = useState<"unlock" | "create">(selectedSafe ? "unlock" : "create");
  const [password, setPassword] = useState("");
  const [confirmPwd, setConfirmPwd] = useState("");
  const [label, setLabel] = useState("");
  const [folderPath, setFolderPath] = useState("");
  const [mirrorPath, setMirrorPath] = useState("");
  const [mode, setMode] = useState<SafeProtectionMode>("dual_lock");
  const [padSmall, setPadSmall] = useState(true);
  const [handleLock, setHandleLock] = useState(true);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    setPanel(selectedSafe ? "unlock" : "create");
    setPassword("");
    setConfirmPwd("");
    setErr(null);
  }, [selectedSafe?.safe_id]);

  const pickDir = async (setter: (p: string) => void, title: string) => {
    const picked = await openDialog({ directory: true, multiple: false, title });
    if (typeof picked === "string") setter(picked);
  };

  const handleOpenExisting = async () => {
    const picked = await openDialog({
      directory: true,
      multiple: false,
      title: "Select Existing Quantum Safe Folder",
    });
    if (typeof picked !== "string") return;
    setErr(null);
    setBusy(true);
    try {
      const entry = await callIpc<{ safe_id: string }>("qsafe_open_existing", { path: picked });
      onRegistryChanged(entry.safe_id);
      setPanel("unlock");
    } catch (e) {
      setErr(parseIpcError(e).message);
    } finally {
      setBusy(false);
    }
  };

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedSafe || !password) return;
    setBusy(true);
    setErr(null);
    try {
      const resp = await callIpc<SafeUnlockResponse>("qsafe_unlock", {
        safeId: selectedSafe.safe_id,
        safePassword: password,
      });
      setPassword("");
      onUnlocked(resp);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    } finally {
      setBusy(false);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!label.trim() || !folderPath.trim()) {
      setErr("Choose a Safe name and target folder on any drive (C:, D:, USB).");
      return;
    }
    if (password.length < 8) {
      setErr("Safe password must be at least 8 characters.");
      return;
    }
    if (password !== confirmPwd) {
      setErr("Safe passwords do not match.");
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      const resp = await callIpc<SafeUnlockResponse>("qsafe_create", {
        path: folderPath.trim(),
        label: label.trim(),
        safePassword: password,
        mode,
        padSmallFiles: padSmall,
        mirrorPath: mirrorPath.trim() || null,
        handleLock,
        ntfsAclShield: false,
      });
      setPassword("");
      setConfirmPwd("");
      onRegistryChanged(resp.safe_id);
      onUnlocked(resp);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    } finally {
      setBusy(false);
    }
  };

  const activePanel = selectedSafe ? panel : "create";

  return (
    <div className="flex-1 flex items-center justify-center p-6 overflow-y-auto">
      <div className="w-full max-w-lg rounded-[14px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-6 space-y-5 shadow-xl">
        <div className="flex items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <ShieldCheck size={22} className="text-[var(--accent-primary)]" />
              <h2 className="text-[17px] font-semibold text-[var(--text-primary)]">
                {activePanel === "unlock" && selectedSafe ? selectedSafe.label : "Create Quantum Safe"}
              </h2>
            </div>
            <p className="text-[12.5px] text-[var(--text-secondary)]">
              Post-quantum encrypted container on any drive (`C:`, `D:`, USB). Real filenames &
              folder structure stay hidden inside signed manifests.
            </p>
          </div>
          {selectedSafe && (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                setErr(null);
                setPanel(activePanel === "unlock" ? "create" : "unlock");
              }}
            >
              {activePanel === "unlock" ? (
                <>
                  <Plus size={14} /> New Safe
                </>
              ) : (
                "Back to Unlock"
              )}
            </Button>
          )}
        </div>

        {err && (
          <div className="rounded-[6px] border border-red-500/30 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)] break-words">
            {err}
          </div>
        )}

        {activePanel === "unlock" && selectedSafe ? (
          <form onSubmit={handleUnlock} className="space-y-4">
            <div className="rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5 space-y-1.5 text-[12px]">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[var(--text-muted)]">Drive Location</span>
                <Badge tone={selectedSafe.disk_accessible ? "emerald" : "danger"}>
                  {selectedSafe.disk_accessible ? "Connected" : "Drive Offline"}
                </Badge>
              </div>
              <div className="font-secret text-[11.5px] text-[var(--text-primary)] break-all">
                {selectedSafe.path}
              </div>
              <div className="text-[11px] text-[var(--text-secondary)]">
                {safeModeLabel(selectedSafe.mode)}
              </div>
            </div>

            <div>
              <FieldLabel htmlFor="qsafe-unlock-pwd">Safe Password</FieldLabel>
              <TextInput
                id="qsafe-unlock-pwd"
                type="password"
                autoFocus
                className="font-secret"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter your Safe Password"
              />
            </div>

            <div className="flex items-center justify-between gap-2">
              <Button type="button" variant="secondary" onClick={handleOpenExisting} disabled={busy}>
                <FolderOpen size={14} />
                Open Other Safe
              </Button>
              <Button
                type="submit"
                variant="primary"
                disabled={busy || !password || !selectedSafe.disk_accessible}
              >
                <Lock size={14} />
                {busy ? "Unlocking…" : "Unlock Safe"}
              </Button>
            </div>
          </form>
        ) : (
          <form onSubmit={handleCreate} className="space-y-3.5">
            <div>
              <FieldLabel htmlFor="qsafe-label">Safe Name</FieldLabel>
              <TextInput
                id="qsafe-label"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="e.g. Personal Media Vault (D:)"
              />
            </div>

            <div>
              <FieldLabel htmlFor="qsafe-path">Storage Folder (Any Drive: C:, D:, USB)</FieldLabel>
              <div className="flex gap-2">
                <TextInput
                  id="qsafe-path"
                  className="font-secret flex-1"
                  value={folderPath}
                  onChange={(e) => setFolderPath(e.target.value)}
                  placeholder="D:\MyQuantumSafe"
                />
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => pickDir(setFolderPath, "Choose Folder for Quantum Safe")}
                >
                  <FolderOpen size={15} />
                </Button>
              </div>
            </div>

            <div>
              <FieldLabel htmlFor="qsafe-mode">Protection Mode</FieldLabel>
              <select
                id="qsafe-mode"
                value={mode}
                onChange={(e) => setMode(e.target.value as SafeProtectionMode)}
                className="w-full rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-2 text-[13px] text-[var(--text-primary)]"
              >
                <option value="dual_lock">Dual-Lock (Vault PQ Key + Safe Password — Recommended)</option>
                <option value="portable_password">Portable (Safe Password — Opens on Any PC)</option>
                <option value="vault_bound">Vault-Bound (PQ Key + Safe Password)</option>
              </select>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <FieldLabel htmlFor="qsafe-new-pwd">Safe Password (min 8 chars)</FieldLabel>
                <TextInput
                  id="qsafe-new-pwd"
                  type="password"
                  className="font-secret"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </div>
              <div>
                <FieldLabel htmlFor="qsafe-confirm-pwd">Confirm Password</FieldLabel>
                <TextInput
                  id="qsafe-confirm-pwd"
                  type="password"
                  className="font-secret"
                  value={confirmPwd}
                  onChange={(e) => setConfirmPwd(e.target.value)}
                />
              </div>
            </div>

            <div>
              <FieldLabel htmlFor="qsafe-mirror">Optional Shadow Mirror Backup Folder</FieldLabel>
              <div className="flex gap-2">
                <TextInput
                  id="qsafe-mirror"
                  className="font-secret flex-1"
                  value={mirrorPath}
                  onChange={(e) => setMirrorPath(e.target.value)}
                  placeholder="Optional second drive for Auto-Heal"
                />
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => pickDir(setMirrorPath, "Choose Optional Shadow Mirror Folder")}
                >
                  <FolderOpen size={15} />
                </Button>
              </div>
            </div>

            <div className="space-y-1.5 text-[12px] text-[var(--text-secondary)]">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  className="accent-[var(--accent-primary)]"
                  checked={padSmall}
                  onChange={(e) => setPadSmall(e.target.checked)}
                />
                <span>Hide small file sizes (pads files &lt; 64 KB to hide `.key`/`.pem` sizes)</span>
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  className="accent-[var(--accent-primary)]"
                  checked={handleLock}
                  onChange={(e) => setHandleLock(e.target.checked)}
                />
                <span>Enable Active Delete/Move Lock while NullKey is running</span>
              </label>
            </div>

            <div className="flex items-center justify-between gap-2 pt-2">
              <Button type="button" variant="secondary" onClick={handleOpenExisting} disabled={busy}>
                <FolderOpen size={14} />
                Open Existing Safe
              </Button>
              <Button type="submit" variant="primary" disabled={busy}>
                {busy ? "Creating…" : "Create Quantum Safe"}
              </Button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
