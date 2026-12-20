import React, { useEffect, useMemo, useRef, useState } from "react";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";
import { Check, Copy, FileLock, FolderOpen, Key, MagnifyingGlass, Trash } from "@phosphor-icons/react";
import { Badge, Button, FieldLabel, TextInput } from "../../components/UiPrimitives";
import {
  callIpc,
  parseIpcError,
  type VaultFileImportResult,
  type VaultFileSummary,
} from "../../lib/ipc";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export const FilesWorkspace: React.FC = () => {
  const [files, setFiles] = useState<VaultFileSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [search, setSearch] = useState("");

  const [sourcePath, setSourcePath] = useState("");
  const [notes, setNotes] = useState("");
  const [shredSource, setShredSource] = useState(false);
  const [importBusy, setImportBusy] = useState(false);

  const [previewText, setPreviewText] = useState<string | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [sshBusy, setSshBusy] = useState(false);
  const [sshPubCopied, setSshPubCopied] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const previewReqRef = useRef(0);

  const loadFiles = async () => {
    const list = await callIpc<VaultFileSummary[]>("files_list");
    setFiles(list);
    setSelectedId((prev) => (prev && list.some((f) => f.id === prev) ? prev : (list[0]?.id ?? null)));
  };

  useEffect(() => {
    loadFiles().catch((e) => setErr(parseIpcError(e).message));
    return () => {
      setPreviewText(null);
    };
  }, []);

  useEffect(() => {
    previewReqRef.current += 1;
    setPreviewText(null);
    setConfirmDelete(false);
    setCopied(false);
    setPreviewBusy(false);
    setSshPubCopied(false);
  }, [selectedId]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return files;
    return files.filter(
      (f) =>
        f.filename.toLowerCase().includes(q) ||
        f.mime_hint.toLowerCase().includes(q) ||
        f.notes.toLowerCase().includes(q),
    );
  }, [files, search]);

  const selected = useMemo(
    () => files.find((f) => f.id === selectedId) ?? null,
    [files, selectedId],
  );

  const pickFile = async () => {
    const picked = await openDialog({
      multiple: false,
      filters: [{ name: "All Sensitive Files", extensions: ["*"] }],
    });
    if (typeof picked === "string") {
      setSourcePath(picked);
      setErr(null);
    }
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sourcePath.trim()) return;
    setImportBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const res = await callIpc<VaultFileImportResult>("files_import", {
        sourcePath: sourcePath.trim(),
        notes,
        shredSource,
      });
      setSourcePath("");
      setNotes("");
      await loadFiles();
      setSelectedId(res.file.id);
      if (res.source_shredded) {
        setMsg(`Locked '${res.file.filename}' (${formatBytes(res.file.plain_size_bytes)}) and shredded original.`);
      } else if (res.shred_warning) {
        setMsg(`Locked '${res.file.filename}'. Note: ${res.shred_warning}`);
      } else {
        setMsg(`Locked '${res.file.filename}' (${formatBytes(res.file.plain_size_bytes)}) into Vault Files.`);
      }
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    } finally {
      setImportBusy(false);
    }
  };

  const handlePreview = async () => {
    if (!selected) return;
    const reqId = ++previewReqRef.current;
    setPreviewBusy(true);
    setPreviewText(null);
    setErr(null);
    try {
      const text = await callIpc<string>("files_preview_text", { fileId: selected.id });
      if (reqId !== previewReqRef.current) return;
      setPreviewText(text);
    } catch (e2) {
      if (reqId !== previewReqRef.current) return;
      setErr(parseIpcError(e2).message);
    } finally {
      if (reqId === previewReqRef.current) {
        setPreviewBusy(false);
      }
    }
  };

  const handleExportDecrypted = async () => {
    if (!selected) return;
    const dest = await saveDialog({ defaultPath: selected.filename });
    if (!dest) return;
    setErr(null);
    setMsg(null);
    try {
      const name = await callIpc<string>("files_export_decrypted", {
        fileId: selected.id,
        destPath: dest,
      });
      setMsg(`Decrypted and SHA-256 verified '${name}' cleanly at destination.`);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleDelete = async () => {
    if (!selected) return;
    setErr(null);
    try {
      await callIpc<boolean>("files_delete", { fileId: selected.id });
      setConfirmDelete(false);
      setMsg(`Removed '${selected.filename}' and deleted encrypted blob.`);
      await loadFiles();
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleCopyPreview = async () => {
    if (!previewText) return;
    try {
      await callIpc("security_copy_secret", {
        secret: previewText,
        label: "Decrypted Vault File",
      });
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleSetSshPolicy = async (sshEnabled: boolean, sshRequireConfirm: boolean) => {
    if (!selected || sshBusy) return;
    setSshBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const updated = await callIpc<VaultFileSummary>("files_set_ssh_policy", {
        fileId: selected.id,
        sshEnabled,
        sshRequireConfirm,
      });
      setFiles((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
      setMsg(
        updated.ssh_enabled
          ? `Registered '${updated.filename}' for Encrypted SSH Agent (${updated.ssh_pub_fingerprint ?? "active"}). Enable the agent in Settings if not started yet.`
          : `Disabled SSH Agent serving for '${updated.filename}'.`,
      );
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    } finally {
      setSshBusy(false);
    }
  };

  const handleCopySshPublicKey = async () => {
    if (!selected?.ssh_public_key) return;
    try {
      await callIpc("security_copy_secret", {
        secret: selected.ssh_public_key,
        label: "SSH Public Key",
      });
      setSshPubCopied(true);
      setTimeout(() => setSshPubCopied(false), 2000);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  return (
    <div className="h-full overflow-y-auto overflow-x-hidden bg-[var(--bg-canvas)] px-7 py-6 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-hairline)] pb-4">
        <div className="flex items-center gap-2.5">
          <FileLock size={22} className="text-[var(--accent-primary)]" />
          <div>
            <h2 className="text-[20px] font-semibold text-[var(--text-primary)]">
              Encrypted Document &amp; SSH Key Locker
            </h2>
            <p className="text-[13px] text-[var(--text-secondary)]">
              64 KiB NKFILE1 XChaCha20-Poly1305 chunked blobs outside SQLite (max 50 MiB/file). Back up your local
              vault folder alongside cloud DB snapshots.
            </p>
          </div>
        </div>
        <Badge tone="emerald">{files.length} Locked Files</Badge>
      </div>

      {err && (
        <div className="rounded-[8px] border border-red-500/25 bg-red-500/10 px-3.5 py-2.5 text-[12.5px] text-[var(--danger)] break-words">
          {err}
        </div>
      )}
      {msg && (
        <div className="rounded-[8px] border border-emerald-500/25 bg-emerald-500/10 px-3.5 py-2.5 text-[12.5px] text-[var(--accent-primary)] break-words">
          {msg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left: Import + List */}
        <div className="lg:col-span-5 space-y-4 min-w-0">
          <form
            onSubmit={handleImport}
            className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-4 space-y-3"
          >
            <div className="text-[14px] font-semibold text-[var(--text-primary)]">Lock New File / Key</div>
            <div>
              <FieldLabel htmlFor="locker-src">Source File (.pem, id_ed25519, .pdf, scan)</FieldLabel>
              <div className="flex gap-2">
                <TextInput
                  id="locker-src"
                  value={sourcePath}
                  onChange={(e) => setSourcePath(e.target.value)}
                  placeholder="Browse file to encrypt into Vault Files"
                  className="flex-1 min-w-0"
                />
                <Button type="button" variant="secondary" onClick={pickFile} className="shrink-0">
                  <FolderOpen size={15} />
                </Button>
              </div>
            </div>
            <div>
              <FieldLabel htmlFor="locker-notes">Optional Description / Purpose</FieldLabel>
              <TextInput
                id="locker-notes"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="e.g. Production SSH deploy key / Passport copy"
              />
            </div>
            <label className="flex items-start gap-2 text-[12px] text-[var(--text-secondary)] cursor-pointer">
              <input
                type="checkbox"
                checked={shredSource}
                onChange={(e) => setShredSource(e.target.checked)}
                className="mt-0.5 accent-emerald-500 cursor-pointer"
              />
              <span>Securely shred unencrypted source file after encryption succeeds</span>
            </label>
            <Button type="submit" variant="primary" className="w-full" disabled={importBusy || !sourcePath.trim()}>
              {importBusy ? "Encrypting Chunks…" : "Encrypt & Lock in Vault"}
            </Button>
          </form>

          <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-4 space-y-3">
            <div className="relative">
              <MagnifyingGlass
                size={15}
                className="absolute left-3 top-1/2 -translate-y-1/2 text-[var(--text-muted)]"
              />
              <TextInput
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search locked documents…"
                className="pl-8"
              />
            </div>
            <div className="max-h-[300px] overflow-y-auto space-y-1.5 pr-1">
              {filtered.length === 0 ? (
                <div className="py-6 text-center text-[12.5px] text-[var(--text-muted)]">
                  No encrypted documents stored yet.
                </div>
              ) : (
                filtered.map((f) => (
                  <button
                    key={f.id}
                    type="button"
                    onClick={() => setSelectedId(f.id)}
                    className={`w-full text-left rounded-[6px] px-3 py-2 border cursor-pointer transition-colors ${
                      selectedId === f.id
                        ? "bg-[var(--bg-selected)] border-emerald-500/35"
                        : "bg-[var(--bg-canvas)] border-[var(--border-hairline)] hover:bg-[var(--bg-hover)]"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[13px] font-medium text-[var(--text-primary)] truncate">
                        {f.filename}
                      </span>
                      <div className="flex items-center gap-1.5 shrink-0">
                        {f.ssh_enabled && (
                          <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium text-[var(--accent-primary)]">
                            SSH
                          </span>
                        )}
                        <span className="text-[11px] font-secret text-[var(--text-muted)]">
                          {formatBytes(f.plain_size_bytes)}
                        </span>
                      </div>
                    </div>
                    <div className="flex items-center justify-between gap-2 mt-1">
                      <span className="text-[11px] text-[var(--text-secondary)] truncate">{f.mime_hint}</span>
                      <span className="text-[10.5px] text-[var(--text-muted)] shrink-0">
                        {f.chunk_count} chunk{f.chunk_count === 1 ? "" : "s"}
                      </span>
                    </div>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>

        {/* Right: Detail & Decrypt Preview */}
        <div className="lg:col-span-7 rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-4 min-w-0">
          {!selected ? (
            <div className="min-h-[320px] flex items-center justify-center text-center text-[13px] text-[var(--text-muted)]">
              Select an encrypted file or SSH key on the left to inspect metadata, preview UTF-8 keys in RAM, or export
              decrypted output.
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[var(--border-hairline)] pb-3">
                <div className="min-w-0">
                  <h3 className="text-[16px] font-semibold text-[var(--text-primary)] break-all">
                    {selected.filename}
                  </h3>
                  <div className="flex flex-wrap items-center gap-2 mt-1.5 text-[11.5px]">
                    <Badge tone="neutral">{selected.mime_hint}</Badge>
                    <Badge tone="emerald">{formatBytes(selected.plain_size_bytes)}</Badge>
                    <Badge tone="neutral">{selected.chunk_count} NKFILE1 chunks</Badge>
                    <span className="text-[var(--text-muted)] font-secret">{selected.created_at}</span>
                  </div>
                </div>
                {!confirmDelete ? (
                  <Button size="sm" variant="danger" onClick={() => setConfirmDelete(true)}>
                    <Trash size={14} />
                    Delete
                  </Button>
                ) : (
                  <div className="flex items-center gap-1.5">
                    <Button size="sm" variant="danger" onClick={handleDelete}>
                      Confirm Delete
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => setConfirmDelete(false)}>
                      Cancel
                    </Button>
                  </div>
                )}
              </div>

              {selected.notes && (
                <div className="rounded-[6px] bg-[var(--bg-canvas)] border border-[var(--border-hairline)] px-3 py-2 text-[12.5px] text-[var(--text-secondary)]">
                  {selected.notes}
                </div>
              )}

              {(selected.is_text_previewable || selected.ssh_enabled) && (
                <div className="rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Key size={15} className="text-[var(--accent-primary)]" />
                      <div>
                        <div className="text-[13px] font-semibold text-[var(--text-primary)]">
                          Encrypted SSH Agent Key
                        </div>
                        <div className="text-[11.5px] text-[var(--text-secondary)]">
                          Serves this key over the Windows Named Pipe while unlocked — zero plaintext file on disk.
                        </div>
                      </div>
                    </div>
                    <Button
                      size="sm"
                      variant={selected.ssh_enabled ? "secondary" : "primary"}
                      disabled={sshBusy}
                      onClick={() =>
                        handleSetSshPolicy(!selected.ssh_enabled, selected.ssh_require_confirm)
                      }
                    >
                      {sshBusy
                        ? "Updating…"
                        : selected.ssh_enabled
                          ? "Disable SSH Agent"
                          : "Serve via SSH Agent"}
                    </Button>
                  </div>

                  {selected.ssh_enabled && (
                    <div className="space-y-2 pt-2 border-t border-[var(--border-hairline)]">
                      <label className="flex items-center gap-2 text-[12px] text-[var(--text-secondary)] cursor-pointer select-none">
                        <input
                          type="checkbox"
                          checked={selected.ssh_require_confirm}
                          disabled={sshBusy}
                          onChange={(e) => handleSetSshPolicy(true, e.target.checked)}
                          className="accent-emerald-500"
                        />
                        Require desktop approval prompt on each SSH sign request
                      </label>
                      {selected.ssh_pub_fingerprint && (
                        <div className="text-[11.5px] text-[var(--text-secondary)] font-secret break-all">
                          Fingerprint: <span className="text-[var(--text-primary)]">{selected.ssh_pub_fingerprint}</span>
                        </div>
                      )}
                      {selected.ssh_public_key && (
                        <div className="flex items-center gap-2">
                          <code className="flex-1 min-w-0 truncate rounded bg-[var(--bg-surface)] border border-[var(--border-hairline)] px-2.5 py-1.5 text-[11px] font-secret text-[var(--text-primary)]">
                            {selected.ssh_public_key}
                          </code>
                          <Button size="sm" variant="secondary" onClick={handleCopySshPublicKey}>
                            {sshPubCopied ? <Check size={13} /> : <Copy size={13} />}
                            {sshPubCopied ? "Copied" : "Copy Public Key"}
                          </Button>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}

              <div className="flex flex-wrap gap-2">
                <Button variant="primary" onClick={handleExportDecrypted}>
                  <FolderOpen size={15} />
                  Decrypt &amp; Save As…
                </Button>
                {selected.is_text_previewable && (
                  <Button variant="secondary" onClick={handlePreview} disabled={previewBusy}>
                    {previewBusy ? "Decrypting in RAM…" : "Preview UTF-8 Key / Text"}
                  </Button>
                )}
                {previewText !== null && (
                  <>
                    <Button variant="secondary" onClick={handleCopyPreview}>
                      {copied ? <Check size={14} /> : <Copy size={14} />}
                      {copied ? "Copied!" : "Copy Text"}
                    </Button>
                    <Button variant="ghost" onClick={() => setPreviewText(null)}>
                      Clear Preview
                    </Button>
                  </>
                )}
              </div>

              <pre className="w-full min-h-[220px] max-h-[420px] overflow-auto rounded-[6px] bg-[var(--bg-canvas)] border border-[var(--border-hairline)] p-3.5 font-secret text-[12.5px] text-[var(--text-primary)] whitespace-pre-wrap break-words selectable">
                {previewText ??
                  (selected.is_text_previewable
                    ? "Decrypted text preview stays strictly in RAM and clears automatically on lock or file switch."
                    : "Binary file (>512 KiB or non-UTF-8). Click 'Decrypt & Save As…' for SHA-256 verified atomic export.")}
              </pre>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
