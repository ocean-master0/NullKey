import React, { useEffect, useMemo, useState } from "react";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";
import { Check, CheckSquare, Copy, Export, FileLock, FolderOpen, Square, Trash } from "@phosphor-icons/react";
import { Badge, Button, FieldLabel, TextInput } from "../../components/UiPrimitives";
import {
  callIpc,
  parseIpcError,
  type BackupPlatformSummary,
  type CardSummary,
  type ExportResult,
  type IdentitySummary,
  type ImportCommitResult,
  type ImportPreviewReport,
  type NoteSummary,
  type PasswordSummary,
} from "../../lib/ipc";

type CategoryTab = "passwords" | "notes" | "backup";

export const ExportWorkspace: React.FC = () => {
  const [format, setFormat] = useState<"txt" | "pdf" | "pqvault">("txt");
  const [scopeMode, setScopeMode] = useState<"all" | "selected">("all");
  const [catTab, setCatTab] = useState<CategoryTab>("passwords");

  const [passwords, setPasswords] = useState<PasswordSummary[]>([]);
  const [notes, setNotes] = useState<NoteSummary[]>([]);
  const [backups, setBackups] = useState<BackupPlatformSummary[]>([]);
  const [extraItemCount, setExtraItemCount] = useState(0);

  const [selectedPwds, setSelectedPwds] = useState<number[]>([]);
  const [selectedNotes, setSelectedNotes] = useState<number[]>([]);
  const [selectedBackups, setSelectedBackups] = useState<string[]>([]);
  const [itemSearch, setItemSearch] = useState("");

  const [masterPassword, setMasterPassword] = useState("");
  const [exportPassword, setExportPassword] = useState("");
  const [outputPath, setOutputPath] = useState("");
  const [exportResult, setExportResult] = useState<ExportResult | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [exportBusy, setExportBusy] = useState(false);

  const [decryptPath, setDecryptPath] = useState("");
  const [decryptPassword, setDecryptPassword] = useState("");
  const [previewText, setPreviewText] = useState<string | null>(null);
  const [previewCopied, setPreviewCopied] = useState(false);
  const [decryptError, setDecryptError] = useState<string | null>(null);
  const [decryptBusy, setDecryptBusy] = useState(false);

  useEffect(() => {
    Promise.all([
      callIpc<PasswordSummary[]>("passwords_list", { query: null }),
      callIpc<NoteSummary[]>("notes_list", { query: null }),
      callIpc<BackupPlatformSummary[]>("backup_codes_list_platforms"),
      callIpc<CardSummary[]>("cards_list", { query: null }).catch(() => []),
      callIpc<IdentitySummary[]>("identities_list", { query: null, kindFilter: null }).catch(
        () => [],
      ),
    ])
      .then(([p, n, b, cards, identities]) => {
        const cleanP = p.filter((i) => !i.quarantined);
        const cleanN = n.filter((i) => !i.quarantined);
        setPasswords(cleanP);
        setNotes(cleanN);
        setBackups(b);
        setExtraItemCount(cards.length + identities.length);
      })
      .catch(() => {});
  }, []);

  const [modeTab, setModeTab] = useState<"export" | "import">("export");
  const [importPath, setImportPath] = useState("");
  const [importFormat, setImportFormat] = useState<
    "auto" | "chrome_csv" | "bitwarden_json" | "keepass_xml" | "generic_csv"
  >("auto");
  const [conflictPolicy, setConflictPolicy] = useState<"skip" | "rename" | "overwrite">("skip");
  const [shredSource, setShredSource] = useState(false);
  const [importPreview, setImportPreview] = useState<ImportPreviewReport | null>(null);
  const [importCommit, setImportCommit] = useState<ImportCommitResult | null>(null);
  const [importError, setImportError] = useState<string | null>(null);
  const [importBusy, setImportBusy] = useState(false);

  const isPqVaultDecrypt = decryptPath.trim().toLowerCase().endsWith(".pqvault");

  const pickSavePath = async () => {
    const ext = format === "pdf" ? "pdf" : format === "pqvault" ? "pqvault" : "enc.txt";
    const picked = await saveDialog({
      defaultPath: `vault_export.${ext}`,
    });
    if (picked) setOutputPath(picked);
  };

  const pickOpenPath = async () => {
    const picked = await openDialog({
      multiple: false,
      filters: [
        { name: "Encrypted Exports", extensions: ["txt", "pdf", "pqvault", "dat"] },
        { name: "All Files", extensions: ["*"] },
      ],
    });
    if (typeof picked === "string") {
      setDecryptPath(picked);
      setDecryptError(null);
      setPreviewText(null);
    }
  };

  const toggleItem = <T extends number | string>(arr: T[], setArr: (v: T[]) => void, id: T) => {
    setArr(arr.includes(id) ? arr.filter((x) => x !== id) : [...arr, id]);
  };

  const needle = itemSearch.trim().toLowerCase();
  const filteredPwds = useMemo(
    () =>
      passwords.filter(
        (p) =>
          !needle ||
          p.website.toLowerCase().includes(needle) ||
          p.username.toLowerCase().includes(needle),
      ),
    [passwords, needle],
  );
  const filteredNotes = useMemo(
    () => notes.filter((n) => !needle || n.title.toLowerCase().includes(needle)),
    [notes, needle],
  );
  const filteredBackups = useMemo(
    () => backups.filter((b) => !needle || b.platform_name.toLowerCase().includes(needle)),
    [backups, needle],
  );

  const selectedTotal = selectedPwds.length + selectedNotes.length + selectedBackups.length;

  const handleExport = async (e: React.FormEvent) => {
    e.preventDefault();
    setExportError(null);
    setExportResult(null);
    if (scopeMode === "selected" && selectedTotal === 0) {
      setExportError("Select at least one password, note, or backup code platform to export.");
      return;
    }
    setExportBusy(true);
    try {
      const res = await callIpc<ExportResult>("export_vault", {
        request: {
          master_password: masterPassword,
          export_password: format === "pqvault" ? "pqvault-sealed" : exportPassword,
          scope_kind: scopeMode,
          password_mode: scopeMode === "all" ? "all" : selectedPwds.length > 0 ? "selected" : "none",
          selected_password_ids: selectedPwds,
          note_mode: scopeMode === "all" ? "all" : selectedNotes.length > 0 ? "selected" : "none",
          selected_note_ids: selectedNotes,
          backup_mode:
            scopeMode === "all" ? "all" : selectedBackups.length > 0 ? "selected" : "none",
          selected_backup_platform_ids: selectedBackups,
          format,
          include_notes: true,
          output_path: outputPath.trim() ? outputPath.trim() : null,
        },
      });
      setExportResult(res);
      setMasterPassword("");
      setExportPassword("");
    } catch (err) {
      setExportError(parseIpcError(err).message);
    } finally {
      setExportBusy(false);
    }
  };

  const handleDecrypt = async (e: React.FormEvent) => {
    e.preventDefault();
    setDecryptError(null);
    setPreviewText(null);
    setDecryptBusy(true);
    try {
      const txt = await callIpc<string>("export_decrypt_preview", {
        filePath: decryptPath,
        password: decryptPassword,
      });
      setPreviewText(txt);
      setDecryptPassword("");
    } catch (err) {
      setDecryptError(parseIpcError(err).message);
    } finally {
      setDecryptBusy(false);
    }
  };

  const handleCopyPreview = async () => {
    if (!previewText) return;
    try {
      await callIpc("security_copy_secret", {
        secret: previewText,
        label: "Decrypted Export Preview",
      });
      setPreviewCopied(true);
      setTimeout(() => setPreviewCopied(false), 2000);
    } catch (err) {
      setDecryptError(parseIpcError(err).message);
    }
  };

  const handleClearPreview = () => {
    setPreviewText(null);
    setDecryptError(null);
    setDecryptPassword("");
    setPreviewCopied(false);
  };

  const pickImportPath = async () => {
    const picked = await openDialog({
      multiple: false,
      filters: [
        { name: "Password Exports", extensions: ["csv", "json", "xml"] },
        { name: "All Files", extensions: ["*"] },
      ],
    });
    if (typeof picked === "string") {
      setImportPath(picked);
      setImportPreview(null);
      setImportCommit(null);
      setImportError(null);
    }
  };

  const handlePreviewImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!importPath.trim()) return;
    setImportBusy(true);
    setImportError(null);
    setImportCommit(null);
    try {
      const rep = await callIpc<ImportPreviewReport>("import_preview", {
        filePath: importPath.trim(),
        formatHint: importFormat,
      });
      setImportPreview(rep);
    } catch (err) {
      setImportError(parseIpcError(err).message);
      setImportPreview(null);
    } finally {
      setImportBusy(false);
    }
  };

  const handleCommitImport = async () => {
    if (!importPath.trim()) return;
    setImportBusy(true);
    setImportError(null);
    try {
      const res = await callIpc<ImportCommitResult>("import_commit", {
        filePath: importPath.trim(),
        formatHint: importFormat,
        conflictPolicy,
        shredSource,
      });
      setImportCommit(res);
      setImportPreview(null);
      if (res.source_shredded) {
        setImportPath("");
      }
      Promise.all([
        callIpc<PasswordSummary[]>("passwords_list", { query: null }),
        callIpc<NoteSummary[]>("notes_list", { query: null }),
      ])
        .then(([pwds, nts]) => {
          setPasswords(pwds.filter((i) => !i.quarantined));
          setNotes(nts.filter((i) => !i.quarantined));
        })
        .catch(() => {});
    } catch (err) {
      setImportError(parseIpcError(err).message);
    } finally {
      setImportBusy(false);
    }
  };

  return (
    <div className="h-full overflow-y-auto overflow-x-hidden bg-[var(--bg-canvas)] px-7 py-6 space-y-5">
      <div className="inline-flex rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-1 gap-1">
        <button
          type="button"
          onClick={() => setModeTab("export")}
          className={`px-3.5 py-1.5 rounded-[6px] text-[12.5px] font-medium cursor-pointer transition-colors ${
            modeTab === "export"
              ? "bg-[var(--bg-selected)] text-[var(--accent-primary)]"
              : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          }`}
        >
          Export &amp; Decrypt
        </button>
        <button
          type="button"
          onClick={() => setModeTab("import")}
          className={`px-3.5 py-1.5 rounded-[6px] text-[12.5px] font-medium cursor-pointer transition-colors ${
            modeTab === "import"
              ? "bg-[var(--bg-selected)] text-[var(--accent-primary)]"
              : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          }`}
        >
          Import &amp; Shred Source
        </button>
      </div>

      {modeTab === "import" ? (
        <div className="w-full grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
          {/* Left: External Manager Importer */}
          <form
            onSubmit={handlePreviewImport}
            className="min-w-0 rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-4"
          >
            <div className="flex items-center justify-between gap-2 border-b border-[var(--border-hairline)] pb-3">
              <div className="flex items-center gap-2 min-w-0">
                <Export size={18} className="text-[var(--accent-primary)] shrink-0" />
                <h2 className="text-[15px] font-semibold text-[var(--text-primary)] truncate">
                  Cross-Manager Safe Importer
                </h2>
              </div>
              <Badge tone="emerald">CSV / JSON / XML</Badge>
            </div>

            <div>
              <FieldLabel htmlFor="imp-path">Source Export File (.csv / .json / .xml)</FieldLabel>
              <div className="flex gap-2 min-w-0">
                <TextInput
                  id="imp-path"
                  value={importPath}
                  onChange={(e) => {
                    setImportPath(e.target.value);
                    setImportPreview(null);
                    setImportCommit(null);
                  }}
                  placeholder="Select Chrome CSV, Bitwarden JSON, or KeePass XML"
                  className="min-w-0 flex-1"
                />
                <Button type="button" variant="secondary" onClick={pickImportPath} className="shrink-0">
                  <FolderOpen size={15} />
                </Button>
              </div>
            </div>

            <div>
              <FieldLabel>Source Format</FieldLabel>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                {[
                  ["auto", "Auto Detect"],
                  ["chrome_csv", "Chrome / Edge CSV"],
                  ["bitwarden_json", "Bitwarden JSON"],
                  ["keepass_xml", "KeePass 2.x XML"],
                  ["generic_csv", "Generic CSV"],
                ].map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    onClick={() => {
                      setImportFormat(
                        id as "auto" | "chrome_csv" | "bitwarden_json" | "keepass_xml" | "generic_csv",
                      );
                      setImportPreview(null);
                    }}
                    className={`py-1.5 px-2.5 rounded-[6px] text-[12px] border cursor-pointer font-medium truncate ${
                      importFormat === id
                        ? "bg-[var(--bg-selected)] border-emerald-500/35 text-[var(--accent-primary)]"
                        : "bg-[var(--bg-canvas)] border-[var(--border-hairline)] text-[var(--text-secondary)]"
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <FieldLabel>Duplicate / Conflict Handling</FieldLabel>
              <div className="grid grid-cols-3 gap-2">
                {[
                  ["skip", "Skip Existing"],
                  ["rename", "Rename (#2)"],
                  ["overwrite", "Overwrite"],
                ].map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setConflictPolicy(id as "skip" | "rename" | "overwrite")}
                    className={`py-1.5 px-2 rounded-[6px] text-[12px] border cursor-pointer font-medium truncate ${
                      conflictPolicy === id
                        ? "bg-[var(--bg-selected)] border-emerald-500/35 text-[var(--accent-primary)]"
                        : "bg-[var(--bg-canvas)] border-[var(--border-hairline)] text-[var(--text-secondary)]"
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <label className="flex items-start gap-2.5 rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3 cursor-pointer">
              <input
                type="checkbox"
                checked={shredSource}
                onChange={(e) => setShredSource(e.target.checked)}
                className="mt-0.5 accent-emerald-500 cursor-pointer"
              />
              <div className="text-[12px] leading-snug">
                <div className="font-medium text-[var(--text-primary)]">
                  Securely shred plaintext source file after commit
                </div>
                <div className="text-[11px] text-[var(--text-muted)]">
                  Runs 2-pass zero &amp; CSPRNG overwrite + random rename before deletion once rows save cleanly.
                </div>
              </div>
            </label>

            {importError && (
              <div className="rounded-[6px] border border-red-500/25 bg-red-500/10 px-3 py-2 text-[12.5px] text-[var(--danger)] break-words">
                {importError}
              </div>
            )}

            <div className="grid grid-cols-2 gap-2">
              <Button
                type="submit"
                variant="secondary"
                disabled={importBusy || !importPath.trim()}
              >
                {importBusy ? "Scanning…" : "Dry-Run Preview"}
              </Button>
              <Button
                type="button"
                variant="primary"
                disabled={importBusy || !importPreview}
                onClick={handleCommitImport}
              >
                Commit to Vault
              </Button>
            </div>
          </form>

          {/* Right: Dry-Run Preview & Commit Report */}
          <div className="min-w-0 rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-4">
            <div className="flex items-center justify-between gap-2 border-b border-[var(--border-hairline)] pb-3">
              <div className="flex items-center gap-2 min-w-0">
                <FileLock size={18} className="text-[var(--accent-primary)] shrink-0" />
                <h2 className="text-[15px] font-semibold text-[var(--text-primary)] truncate">
                  Import Verification &amp; Summary
                </h2>
              </div>
              {importPreview && <Badge tone="emerald">{importPreview.detected_format}</Badge>}
            </div>

            {importCommit && (
              <div className="rounded-[6px] border border-emerald-500/30 bg-emerald-500/10 p-3.5 space-y-1.5 text-[12.5px]">
                <div className="font-semibold text-[var(--accent-primary)] flex items-center gap-1.5">
                  <Check size={15} />
                  Import Committed ({importCommit.detected_format})
                </div>
                <div className="text-[var(--text-primary)]">
                  Logins: {importCommit.imported_passwords} added, {importCommit.updated_passwords} updated • Notes:{" "}
                  {importCommit.imported_notes} added, {importCommit.updated_notes} updated • Skipped conflicts:{" "}
                  {importCommit.skipped_conflicts}
                </div>
                <div className="text-[11.5px] text-[var(--text-secondary)]">
                  {importCommit.source_shredded
                    ? "Plaintext source file securely shredded & deleted."
                    : "Original source file left untouched on disk."}
                </div>
              </div>
            )}

            {importPreview ? (
              <div className="space-y-3">
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-[12px]">
                  <Badge tone="emerald">New Logins: {importPreview.new_passwords}</Badge>
                  <Badge tone={importPreview.conflict_passwords > 0 ? "warning" : "neutral"}>
                    Login Conflicts: {importPreview.conflict_passwords}
                  </Badge>
                  <Badge tone="emerald">New Notes: {importPreview.new_notes}</Badge>
                  <Badge tone={importPreview.conflict_notes > 0 ? "warning" : "neutral"}>
                    Note Conflicts: {importPreview.conflict_notes}
                  </Badge>
                  <Badge tone={importPreview.skipped_count > 0 ? "warning" : "neutral"}>
                    Skipped Rows: {importPreview.skipped_count}
                  </Badge>
                  <Badge tone={importPreview.phishing_warning_count > 0 ? "danger" : "neutral"}>
                    Phishing Flags: {importPreview.phishing_warning_count}
                  </Badge>
                </div>

                {importPreview.phishing_warnings.length > 0 && (
                  <div className="rounded-[6px] border border-red-500/30 bg-red-500/12 p-2.5 space-y-1 text-[11.5px] text-[var(--danger)]">
                    <div className="font-semibold">Suspicious / Lookalike URLs Detected:</div>
                    {importPreview.phishing_warnings.map((w, idx) => (
                      <div key={idx}>{w}</div>
                    ))}
                  </div>
                )}

                {importPreview.sample_items.length > 0 && (
                  <div className="rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-2.5 space-y-1.5 max-h-[260px] overflow-y-auto">
                    <div className="text-[11px] uppercase tracking-wider text-[var(--text-muted)] px-1">
                      Sample Parsed Records
                    </div>
                    {importPreview.sample_items.map((item, idx) => (
                      <div
                        key={`${item.kind}-${item.title}-${idx}`}
                        className="flex items-center justify-between gap-2 px-2 py-1 rounded-[5px] bg-[var(--bg-surface)] text-[12px]"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="truncate font-medium text-[var(--text-primary)]">{item.title}</div>
                          {item.username && (
                            <div className="truncate text-[11px] text-[var(--text-muted)]">{item.username}</div>
                          )}
                        </div>
                        <div className="flex items-center gap-1 shrink-0">
                          <Badge tone="neutral">{item.kind}</Badge>
                          {item.has_totp && <Badge tone="emerald">2FA</Badge>}
                          {item.phishing_risk && <Badge tone="danger">Phishing Risk</Badge>}
                          {item.conflict && <Badge tone="warning">Conflict</Badge>}
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {importPreview.skipped_samples.length > 0 && (
                  <div className="rounded-[6px] border border-amber-500/25 bg-amber-500/10 p-2.5 space-y-1 text-[11.5px] text-amber-200">
                    <div className="font-medium">Skipped Row Samples:</div>
                    {importPreview.skipped_samples.map((s) => (
                      <div key={s.row_number}>
                        Row #{s.row_number}: {s.reason}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ) : !importCommit ? (
              <div className="min-h-[220px] flex items-center justify-center text-center rounded-[6px] border border-dashed border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-5 text-[12.5px] text-[var(--text-muted)]">
                Choose a Chrome/Edge CSV, Bitwarden unencrypted JSON, KeePass 2.x XML, or Generic CSV file and run{" "}
                <strong className="mx-1 text-[var(--text-secondary)]">Dry-Run Preview</strong> to inspect conflicts and
                parsed TOTP secrets before writing to your encrypted vault.
              </div>
            ) : null}
          </div>
        </div>
      ) : (
        <div className="w-full grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
        {/* Left: Encrypted Vault Export */}
        <form
          onSubmit={handleExport}
          className="min-w-0 rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-4"
        >
          <div className="flex items-center justify-between gap-2 border-b border-[var(--border-hairline)] pb-3">
            <div className="flex items-center gap-2 min-w-0">
              <Export size={18} className="text-[var(--accent-primary)] shrink-0" />
              <h2 className="text-[15px] font-semibold text-[var(--text-primary)] truncate">
                Encrypted Vault Export
              </h2>
            </div>
            <Badge tone="neutral">All Formats</Badge>
          </div>

          <div className="grid grid-cols-3 gap-2">
            {[
              ["txt", "APMPQ1 TXT"],
              ["pdf", "AES-256 PDF"],
              ["pqvault", ".pqvault"],
            ].map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setFormat(id as "txt" | "pdf" | "pqvault")}
                className={`py-2 px-2 rounded-[6px] text-[12px] border cursor-pointer font-medium truncate ${
                  format === id
                    ? "bg-[var(--bg-selected)] border-emerald-500/35 text-[var(--accent-primary)]"
                    : "bg-[var(--bg-canvas)] border-[var(--border-hairline)] text-[var(--text-secondary)]"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {/* Granular Scope Selector */}
          <div className="space-y-2.5">
            <FieldLabel>Export Scope</FieldLabel>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => setScopeMode("all")}
                className={`py-1.5 px-3 rounded-[6px] text-[12px] border cursor-pointer font-medium ${
                  scopeMode === "all"
                    ? "bg-[var(--bg-selected)] border-emerald-500/35 text-[var(--accent-primary)]"
                    : "bg-[var(--bg-canvas)] border-[var(--border-hairline)] text-[var(--text-secondary)]"
                }`}
              >
                Everything ({passwords.length + notes.length + backups.length + extraItemCount})
              </button>
              <button
                type="button"
                onClick={() => setScopeMode("selected")}
                className={`py-1.5 px-3 rounded-[6px] text-[12px] border cursor-pointer font-medium ${
                  scopeMode === "selected"
                    ? "bg-[var(--bg-selected)] border-emerald-500/35 text-[var(--accent-primary)]"
                    : "bg-[var(--bg-canvas)] border-[var(--border-hairline)] text-[var(--text-secondary)]"
                }`}
              >
                Select Items ({selectedTotal})
              </button>
            </div>

            {scopeMode === "selected" && (
              <div className="rounded-[8px] bg-[var(--bg-canvas)] border border-[var(--border-hairline)] p-2.5 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-1.5 border-b border-[var(--border-hairline)] pb-2">
                  <div className="flex gap-1">
                    {[
                      ["passwords", `Passwords (${selectedPwds.length}/${passwords.length})`],
                      ["notes", `Notes (${selectedNotes.length}/${notes.length})`],
                      ["backup", `Backup Codes (${selectedBackups.length}/${backups.length})`],
                    ].map(([tid, label]) => (
                      <button
                        key={tid}
                        type="button"
                        onClick={() => setCatTab(tid as CategoryTab)}
                        className={`px-2 py-1 rounded-[6px] text-[11px] font-medium cursor-pointer ${
                          catTab === tid
                            ? "bg-[var(--bg-selected)] text-[var(--accent-primary)]"
                            : "text-[var(--text-secondary)] hover:bg-[var(--bg-hover)]"
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                  <div className="flex gap-1 text-[11px]">
                    <button
                      type="button"
                      onClick={() => {
                        if (catTab === "passwords") setSelectedPwds(passwords.map((p) => p.id));
                        else if (catTab === "notes") setSelectedNotes(notes.map((n) => n.id));
                        else setSelectedBackups(backups.map((b) => b.platform_id));
                      }}
                      className="px-1.5 py-0.5 rounded text-[var(--accent-primary)] hover:bg-[var(--bg-hover)] cursor-pointer"
                    >
                      All
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        if (catTab === "passwords") setSelectedPwds([]);
                        else if (catTab === "notes") setSelectedNotes([]);
                        else setSelectedBackups([]);
                      }}
                      className="px-1.5 py-0.5 rounded text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] cursor-pointer"
                    >
                      Clear
                    </button>
                  </div>
                </div>

                <TextInput
                  value={itemSearch}
                  onChange={(e) => setItemSearch(e.target.value)}
                  placeholder="Filter items to export…"
                  className="py-1 text-[12px]"
                />

                <div className="max-h-[156px] overflow-y-auto space-y-1 pr-1">
                  {catTab === "passwords" &&
                    (filteredPwds.length === 0 ? (
                      <div className="text-[11.5px] text-[var(--text-muted)] py-2 text-center">
                        No matching passwords.
                      </div>
                    ) : (
                      filteredPwds.map((p) => {
                        const checked = selectedPwds.includes(p.id);
                        return (
                          <button
                            key={p.id}
                            type="button"
                            onClick={() => toggleItem(selectedPwds, setSelectedPwds, p.id)}
                            className="w-full min-w-0 flex items-center gap-2 px-2 py-1 rounded-[6px] hover:bg-[var(--bg-hover)] text-left cursor-pointer"
                          >
                            {checked ? (
                              <CheckSquare size={15} className="text-[var(--accent-primary)] shrink-0" />
                            ) : (
                              <Square size={15} className="text-[var(--text-muted)] shrink-0" />
                            )}
                            <span className="truncate text-[12px] text-[var(--text-primary)] flex-1">
                              {p.website}
                            </span>
                            <span className="truncate text-[11px] text-[var(--text-muted)] max-w-[40%]">
                              {p.username}
                            </span>
                          </button>
                        );
                      })
                    ))}

                  {catTab === "notes" &&
                    (filteredNotes.length === 0 ? (
                      <div className="text-[11.5px] text-[var(--text-muted)] py-2 text-center">
                        No matching notes.
                      </div>
                    ) : (
                      filteredNotes.map((n) => {
                        const checked = selectedNotes.includes(n.id);
                        return (
                          <button
                            key={n.id}
                            type="button"
                            onClick={() => toggleItem(selectedNotes, setSelectedNotes, n.id)}
                            className="w-full min-w-0 flex items-center gap-2 px-2 py-1 rounded-[6px] hover:bg-[var(--bg-hover)] text-left cursor-pointer"
                          >
                            {checked ? (
                              <CheckSquare size={15} className="text-[var(--accent-primary)] shrink-0" />
                            ) : (
                              <Square size={15} className="text-[var(--text-muted)] shrink-0" />
                            )}
                            <span className="truncate text-[12px] text-[var(--text-primary)] flex-1">
                              {n.title}
                            </span>
                          </button>
                        );
                      })
                    ))}

                  {catTab === "backup" &&
                    (filteredBackups.length === 0 ? (
                      <div className="text-[11.5px] text-[var(--text-muted)] py-2 text-center">
                        No backup code platforms.
                      </div>
                    ) : (
                      filteredBackups.map((b) => {
                        const checked = selectedBackups.includes(b.platform_id);
                        return (
                          <button
                            key={b.platform_id}
                            type="button"
                            onClick={() =>
                              toggleItem(selectedBackups, setSelectedBackups, b.platform_id)
                            }
                            className="w-full min-w-0 flex items-center gap-2 px-2 py-1 rounded-[6px] hover:bg-[var(--bg-hover)] text-left cursor-pointer"
                          >
                            {checked ? (
                              <CheckSquare size={15} className="text-[var(--accent-primary)] shrink-0" />
                            ) : (
                              <Square size={15} className="text-[var(--text-muted)] shrink-0" />
                            )}
                            <span className="truncate text-[12px] text-[var(--text-primary)] flex-1">
                              {b.platform_name}
                            </span>
                            <Badge tone="neutral">{b.total} codes</Badge>
                          </button>
                        );
                      })
                    ))}
                </div>
              </div>
            )}
          </div>

          {format !== "pqvault" && (
            <div>
              <FieldLabel htmlFor="exp-pass">File Encryption Password</FieldLabel>
              <TextInput
                id="exp-pass"
                type="password"
                className="font-secret"
                value={exportPassword}
                onChange={(e) => setExportPassword(e.target.value)}
                placeholder="Separate password to lock exported file"
              />
            </div>
          )}

          <div>
            <FieldLabel htmlFor="exp-master">Confirm Master Password (Gate)</FieldLabel>
            <TextInput
              id="exp-master"
              type="password"
              className="font-secret"
              value={masterPassword}
              onChange={(e) => setMasterPassword(e.target.value)}
              placeholder="Required for export authorization"
            />
          </div>

          <div>
            <FieldLabel htmlFor="exp-dest">Destination Path (optional)</FieldLabel>
            <div className="flex gap-2 min-w-0">
              <TextInput
                id="exp-dest"
                value={outputPath}
                onChange={(e) => setOutputPath(e.target.value)}
                placeholder="Defaults to vault exports/ directory"
                className="min-w-0 flex-1"
              />
              <Button type="button" variant="secondary" onClick={pickSavePath} className="shrink-0">
                Browse
              </Button>
            </div>
          </div>

          {exportError && (
            <div className="rounded-[6px] border border-red-500/25 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)] break-words">
              {exportError}
            </div>
          )}
          {exportResult && (
            <div className="rounded-[6px] border border-emerald-500/25 bg-emerald-500/10 px-3 py-2 text-[12px] text-[var(--accent-primary)] selectable break-all overflow-hidden">
              Exported {exportResult.exported_count} item(s) to {exportResult.output_path}
            </div>
          )}

          <Button
            type="submit"
            variant="primary"
            className="w-full"
            disabled={
              exportBusy ||
              !masterPassword ||
              (format !== "pqvault" && !exportPassword) ||
              (scopeMode === "selected" && selectedTotal === 0)
            }
          >
            {exportBusy ? "Encrypting Export…" : "Export Encrypted File"}
          </Button>
        </form>

        {/* Right: Decrypt & Preview */}
        <div className="min-w-0 rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-4 flex flex-col">
          <div className="flex items-center justify-between gap-2 border-b border-[var(--border-hairline)] pb-3">
            <div className="flex items-center gap-2 min-w-0">
              <FileLock size={18} className="text-[var(--accent-primary)] shrink-0" />
              <h2 className="text-[15px] font-semibold text-[var(--text-primary)] truncate">
                Decrypt & Preview Export
              </h2>
            </div>
            <Badge tone="neutral" className="shrink-0">
              TXT / PDF / .pqvault / V1
            </Badge>
          </div>

          <form onSubmit={handleDecrypt} className="space-y-3">
            <div>
              <FieldLabel htmlFor="dec-path">Encrypted File (.enc.txt / .pdf / .pqvault / V1)</FieldLabel>
              <div className="flex gap-2 min-w-0">
                <TextInput
                  id="dec-path"
                  value={decryptPath}
                  onChange={(e) => setDecryptPath(e.target.value)}
                  placeholder="Select encrypted export file"
                  className="min-w-0 flex-1"
                />
                <Button type="button" variant="secondary" onClick={pickOpenPath} className="shrink-0">
                  <FolderOpen size={15} />
                </Button>
              </div>
            </div>
            <div>
              <FieldLabel htmlFor="dec-pass">
                {isPqVaultDecrypt
                  ? "File Decryption Password (optional for .pqvault)"
                  : "File Decryption Password"}
              </FieldLabel>
              <TextInput
                id="dec-pass"
                type="password"
                className="font-secret"
                value={decryptPassword}
                onChange={(e) => setDecryptPassword(e.target.value)}
                placeholder={
                  isPqVaultDecrypt
                    ? "Verified automatically using your unlocked vault PQ keys"
                    : "Export / PDF password"
                }
              />
            </div>
            <Button
              type="submit"
              variant="secondary"
              className="w-full"
              disabled={decryptBusy || !decryptPath.trim() || (!isPqVaultDecrypt && !decryptPassword)}
            >
              {decryptBusy ? "Decrypting…" : "Decrypt & Preview"}
            </Button>
          </form>

          {decryptError && (
            <div className="rounded-[6px] border border-red-500/25 bg-red-500/10 px-3 py-2 text-[12.5px] text-[var(--danger)] break-words">
              {decryptError}
            </div>
          )}

          {previewText !== null && (
            <div className="flex items-center justify-between gap-2 pt-1">
              <span className="text-[12px] font-medium text-[var(--accent-primary)]">
                Decrypted Content Preview
              </span>
              <div className="flex items-center gap-1.5">
                <Button size="sm" variant="secondary" type="button" onClick={handleCopyPreview}>
                  {previewCopied ? <Check size={14} /> : <Copy size={14} />}
                  {previewCopied ? "Copied!" : "Copy Preview"}
                </Button>
                <Button size="sm" variant="ghost" type="button" onClick={handleClearPreview}>
                  <Trash size={14} />
                  Clear Preview
                </Button>
              </div>
            </div>
          )}

          <pre className="w-full min-w-0 min-h-[240px] max-h-[420px] overflow-auto rounded-[6px] bg-[var(--bg-canvas)] border border-[var(--border-hairline)] p-3.5 font-secret text-[12.5px] text-[var(--text-primary)] whitespace-pre-wrap break-words selectable">
            {previewText ?? "Decrypted content preview will appear here cleanly."}
          </pre>
        </div>
      </div>
      )}
    </div>
  );
};
