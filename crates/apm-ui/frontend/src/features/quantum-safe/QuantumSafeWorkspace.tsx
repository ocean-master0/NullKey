import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Export,
  Eye,
  File,
  FileAudio,
  FileImage,
  FilePdf,
  FilePlus,
  FileText,
  FileVideo,
  Folder,
  FolderPlus,
  Key,
  Lock,
  MagnifyingGlass,
  PencilSimple,
  ShieldCheck,
  ShieldSlash,
  ShieldWarning,
  Trash,
  X,
} from "@phosphor-icons/react";
import { Badge, Button, TextInput } from "../../components/UiPrimitives";
import {
  callIpc,
  parseIpcError,
  subscribeEvent,
  type ExportCollisionPolicy,
  type SafeEncryptResult,
  type SafeEntry,
  type SafeExportResult,
  type SafeRegistryItemView,
  type SafeTamperEvent,
  type SafeTransferProgress,
  type SafeUnlockResponse,
  type SourceDeleteMode,
} from "../../lib/ipc";
import { EncryptModal } from "./EncryptModal";
import { ExportModal } from "./ExportModal";
import { PreviewModal } from "./PreviewModal";
import { buildSafeBreadcrumbs, filterSafeEntries, formatSafeBytes } from "./safeHelpers";
import { SafeLockScreen } from "./SafeLockScreen";
import { ShieldPanel } from "./ShieldPanel";

const CATEGORY_PILLS = [
  { id: "all", label: "All" },
  { id: "video", label: "Video" },
  { id: "audio", label: "Audio" },
  { id: "pdf", label: "PDF" },
  { id: "image", label: "Images" },
  { id: "key", label: "Keys" },
  { id: "text", label: "Text" },
];

export const QuantumSafeWorkspace: React.FC = () => {
  const [registry, setRegistry] = useState<SafeRegistryItemView[]>([]);
  const [selectedSafeId, setSelectedSafeId] = useState<string | null>(null);
  const [entries, setEntries] = useState<SafeEntry[]>([]);
  const [currentFolderId, setCurrentFolderId] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());

  const [encryptModalMode, setEncryptModalMode] = useState<"files" | "folder" | null>(null);
  const [exportModalIds, setExportModalIds] = useState<string[] | null>(null);
  const [previewEntry, setPreviewEntry] = useState<SafeEntry | null>(null);
  const [shieldOpen, setShieldOpen] = useState(false);

  const [newFolderOpen, setNewFolderOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState("");
  const [renameTarget, setRenameTarget] = useState<SafeEntry | null>(null);
  const [renameValue, setRenameValue] = useState("");
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);

  const [tamperEvents, setTamperEvents] = useState<SafeTamperEvent[]>([]);
  const [progress, setProgress] = useState<SafeTransferProgress | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  // Keeps async event listeners synced with the active Safe without stale closures.
  const selectedSafeIdRef = useRef<string | null>(null);
  selectedSafeIdRef.current = selectedSafeId;

  const selectedSafe = useMemo(
    () => registry.find((r) => r.safe_id === selectedSafeId) ?? registry[0] ?? null,
    [registry, selectedSafeId],
  );

  const refreshRegistry = async (preferredId?: string) => {
    try {
      const list = await callIpc<SafeRegistryItemView[]>("qsafe_list_registry");
      setRegistry(list);
      const nextId = preferredId ?? selectedSafeIdRef.current ?? list[0]?.safe_id ?? null;
      selectedSafeIdRef.current = nextId;
      setSelectedSafeId(nextId);
      const target = list.find((r) => r.safe_id === nextId);
      if (target?.unlocked) {
        const ent = await callIpc<SafeEntry[]>("qsafe_list_entries", { safeId: target.safe_id });
        setEntries(ent);
      } else {
        setEntries([]);
      }
      if (nextId) {
        const evs = await callIpc<SafeTamperEvent[]>("qsafe_list_tamper_events", { safeId: nextId });
        setTamperEvents(evs);
      }
    } catch (e) {
      setErr(parseIpcError(e).message);
    }
  };

  useEffect(() => {
    refreshRegistry();
    let active = true;
    const unsubs: Array<() => void> = [];
    subscribeEvent<SafeTransferProgress>("qsafe-progress", (p) => {
      if (active) setProgress(p);
    })
      .then((u) => (active ? unsubs.push(u) : u()))
      .catch(() => {});
    subscribeEvent<SafeTamperEvent>("qsafe-tamper-alert", (ev) => {
      if (!active) return;
      setTamperEvents((prev) => [...prev.slice(-49), ev]);
      setPreviewEntry(null);
      setErr(`TAMPER ALERT: ${ev.kind.toUpperCase()} on ${ev.target} — Safe locked!`);
      refreshRegistry();
    })
      .then((u) => (active ? unsubs.push(u) : u()))
      .catch(() => {});
    return () => {
      active = false;
      for (const u of unsubs) u();
    };
  }, []);

  const visibleEntries = useMemo(
    () => filterSafeEntries(entries, currentFolderId, query, categoryFilter),
    [entries, currentFolderId, query, categoryFilter],
  );
  const breadcrumbs = useMemo(
    () => buildSafeBreadcrumbs(entries, currentFolderId),
    [entries, currentFolderId],
  );

  const handleUnlocked = (resp: SafeUnlockResponse) => {
    setSelectedSafeId(resp.safe_id);
    setEntries(resp.entries);
    setCurrentFolderId(null);
    setSelectedIds(new Set());
    if (resp.warning) setErr(resp.warning);
    else setNotice(`Unlocked '${resp.label}'.`);
    refreshRegistry(resp.safe_id);
  };

  const handleLock = async () => {
    if (!selectedSafe) return;
    setPreviewEntry(null);
    await callIpc("qsafe_lock", { safeId: selectedSafe.safe_id }).catch(() => {});
    setEntries([]);
    setSelectedIds(new Set());
    refreshRegistry(selectedSafe.safe_id);
  };

  const handleEncryptStart = async (sources: string[], deleteMode: SourceDeleteMode) => {
    if (!selectedSafe) return;
    const opId = `enc-${Date.now()}`;
    setErr(null);
    setNotice(null);
    try {
      const res = await callIpc<SafeEncryptResult>("qsafe_encrypt_paths", {
        safeId: selectedSafe.safe_id,
        parentFolderId: currentFolderId,
        sources,
        deleteMode,
        opId,
      });
      const warn = res.delete_errors.length > 0 ? ` Delete issues: ${res.delete_errors.join("; ")}` : "";
      setNotice(
        `Encrypted ${res.added_files} file(s), ${res.added_folders} folder(s)` +
          (res.deleted_sources > 0 ? `, removed ${res.deleted_sources} verified source(s)` : "") +
          (res.skipped_symlinks > 0 ? `, skipped ${res.skipped_symlinks} symlink(s)` : "") +
          "." +
          warn,
      );
      await refreshRegistry(selectedSafe.safe_id);
    } catch (e) {
      setErr(parseIpcError(e).message);
    } finally {
      setProgress(null);
    }
  };

  const handleExportStart = async (destDir: string, collision: ExportCollisionPolicy) => {
    if (!selectedSafe || exportModalIds === null) return;
    const opId = `exp-${Date.now()}`;
    setErr(null);
    setNotice(null);
    try {
      const res = await callIpc<SafeExportResult>("qsafe_export_entries", {
        safeId: selectedSafe.safe_id,
        entryIds: exportModalIds,
        destDir,
        collision,
        opId,
      });
      setNotice(
        `Exported ${res.exported_files} file(s) to ${res.dest_dir}` +
          (res.skipped_existing > 0 ? ` (${res.skipped_existing} skipped)` : "") +
          ". Delete plaintext copies when finished.",
      );
    } catch (e) {
      setErr(parseIpcError(e).message);
    } finally {
      setProgress(null);
    }
  };

  const handleNewFolder = () => {
    if (!selectedSafe) return;
    setNewFolderName("");
    setNewFolderOpen(true);
  };

  const submitNewFolder = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedSafe || !newFolderName.trim()) return;
    const name = newFolderName.trim();
    setNewFolderOpen(false);
    setErr(null);
    try {
      await callIpc("qsafe_create_folder", {
        safeId: selectedSafe.safe_id,
        parentId: currentFolderId,
        name,
      });
      await refreshRegistry(selectedSafe.safe_id);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleDeleteSelected = () => {
    if (!selectedSafe || selectedIds.size === 0) return;
    setConfirmDeleteOpen(true);
  };

  const submitDeleteSelected = async () => {
    if (!selectedSafe || selectedIds.size === 0) return;
    setConfirmDeleteOpen(false);
    setErr(null);
    try {
      await callIpc("qsafe_delete_entries", {
        safeId: selectedSafe.safe_id,
        entryIds: [...selectedIds],
      });
      if (previewEntry && selectedIds.has(previewEntry.id)) {
        setPreviewEntry(null);
      }
      setSelectedIds(new Set());
      await refreshRegistry(selectedSafe.safe_id);
    } catch (e) {
      setErr(parseIpcError(e).message);
    }
  };

  const handleRenameEntry = (entry: SafeEntry) => {
    if (!selectedSafe) return;
    setRenameTarget(entry);
    setRenameValue(entry.name);
  };

  const submitRenameEntry = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedSafe || !renameTarget) return;
    const next = renameValue.trim();
    const target = renameTarget;
    setRenameTarget(null);
    if (!next || next === target.name) return;
    setErr(null);
    try {
      await callIpc("qsafe_rename_entry", {
        safeId: selectedSafe.safe_id,
        entryId: target.id,
        newName: next,
      });
      if (previewEntry?.id === target.id) {
        setPreviewEntry({ ...previewEntry, name: next });
      }
      await refreshRegistry(selectedSafe.safe_id);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleToggleNoCopy = async (entry: SafeEntry, nextNoCopy: boolean) => {
    if (!selectedSafe || entry.kind !== "file") return;
    setErr(null);
    try {
      await callIpc("qsafe_set_no_copy", {
        safeId: selectedSafe.safe_id,
        entryId: entry.id,
        noCopy: nextNoCopy,
      });
      if (previewEntry?.id === entry.id) {
        setPreviewEntry({ ...previewEntry, no_copy: nextNoCopy });
      }
      await refreshRegistry(selectedSafe.safe_id);
      setNotice(
        nextNoCopy
          ? `Protected View (No-Copy) enabled for '${entry.name}'.`
          : `Protected View (No-Copy) disabled for '${entry.name}'.`,
      );
    } catch (e) {
      setErr(parseIpcError(e).message);
    }
  };

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const entryIcon = (entry: SafeEntry) => {
    if (entry.kind === "folder") return <Folder size={17} className="text-amber-400" />;
    switch (entry.category) {
      case "video":
        return <FileVideo size={17} className="text-violet-400" />;
      case "audio":
        return <FileAudio size={17} className="text-pink-400" />;
      case "pdf":
        return <FilePdf size={17} className="text-red-400" />;
      case "image":
        return <FileImage size={17} className="text-sky-400" />;
      case "key":
        return <Key size={17} className="text-[var(--accent-primary)]" />;
      case "text":
        return <FileText size={17} className="text-emerald-300" />;
      default:
        return <File size={17} className="text-[var(--text-muted)]" />;
    }
  };

  return (
    <div className="flex-1 flex flex-col min-h-0 bg-[var(--bg-canvas)]">
      {/* Top Safe Registry Bar */}
      <div className="px-5 py-3 border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 flex-wrap">
          <ShieldCheck size={19} className="text-[var(--accent-primary)]" />
          <h1 className="text-[15.5px] font-semibold text-[var(--text-primary)]">Quantum Safe</h1>
          {registry.length > 0 && (
            <select
              value={selectedSafe?.safe_id ?? ""}
              onChange={(e) => {
                setPreviewEntry(null);
                setSelectedSafeId(e.target.value);
                setCurrentFolderId(null);
                setSelectedIds(new Set());
                setErr(null);
                setNotice(null);
                refreshRegistry(e.target.value);
              }}
              className="rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 py-1 text-[12.5px] text-[var(--text-primary)]"
            >
              {registry.map((r) => (
                <option key={r.safe_id} value={r.safe_id}>
                  {r.label} ({r.unlocked ? "Unlocked" : "Locked"})
                </option>
              ))}
            </select>
          )}
          {selectedSafe && (
            <Badge tone={tamperEvents.length > 0 ? "danger" : selectedSafe.monitor_enabled ? "emerald" : "neutral"}>
              {tamperEvents.length > 0
                ? `${tamperEvents.length} Tamper Alert(s)`
                : selectedSafe.monitor_enabled
                  ? "Monitor Active"
                  : "Monitor Paused"}
            </Badge>
          )}
        </div>

        <div className="flex items-center gap-2">
          {selectedSafe && (
            <Button size="sm" variant="secondary" onClick={() => setShieldOpen(true)}>
              {tamperEvents.length > 0 ? (
                <ShieldWarning size={14} className="text-[var(--danger)]" />
              ) : (
                <ShieldCheck size={14} />
              )}
              Shield &amp; Monitor
            </Button>
          )}
          {selectedSafe?.unlocked && (
            <Button size="sm" variant="ghost" onClick={handleLock}>
              <Lock size={14} />
              Lock Safe
            </Button>
          )}
        </div>
      </div>

      {err && (
        <div className="mx-5 mt-3 rounded-[6px] border border-red-500/30 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)] flex items-center justify-between gap-2">
          <span>{err}</span>
          <button type="button" onClick={() => setErr(null)} className="cursor-pointer">
            <X size={14} />
          </button>
        </div>
      )}
      {notice && (
        <div className="mx-5 mt-3 rounded-[6px] border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-[12px] text-[var(--accent-primary)] flex items-center justify-between gap-2">
          <span>{notice}</span>
          <button type="button" onClick={() => setNotice(null)} className="cursor-pointer">
            <X size={14} />
          </button>
        </div>
      )}

      {!selectedSafe || !selectedSafe.unlocked ? (
        <SafeLockScreen
          selectedSafe={selectedSafe}
          onUnlocked={handleUnlocked}
          onRegistryChanged={(id) => refreshRegistry(id)}
        />
      ) : (
        <div className="flex-1 flex flex-col min-h-0 px-5 py-3 space-y-3">
          {/* Action Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 flex-wrap">
              <Button size="sm" variant="primary" onClick={() => setEncryptModalMode("files")}>
                <FilePlus size={14} /> Encrypt File
              </Button>
              <Button size="sm" variant="secondary" onClick={() => setEncryptModalMode("folder")}>
                <FolderPlus size={14} /> Encrypt Folder
              </Button>
              <Button size="sm" variant="secondary" onClick={handleNewFolder}>
                <Folder size={14} /> New Folder
              </Button>
              <Button size="sm" variant="secondary" onClick={() => setExportModalIds([...selectedIds])}>
                <Export size={14} /> {selectedIds.size > 0 ? `Export (${selectedIds.size})` : "Export All"}
              </Button>
              {selectedIds.size > 0 && (
                <Button size="sm" variant="ghost" onClick={handleDeleteSelected}>
                  <Trash size={14} className="text-[var(--danger)]" />
                  Delete ({selectedIds.size})
                </Button>
              )}
            </div>

            <div className="relative w-60">
              <MagnifyingGlass
                size={14}
                className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)]"
              />
              <TextInput
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search encrypted files…"
                className="pl-8 py-1.5 text-[12.5px]"
              />
            </div>
          </div>

          {/* Breadcrumbs & Category Pills */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-[12px] text-[var(--text-secondary)]">
              <button
                type="button"
                onClick={() => setCurrentFolderId(null)}
                className="hover:text-[var(--text-primary)] font-medium cursor-pointer"
              >
                {selectedSafe.label}
              </button>
              {breadcrumbs.map((bc) => (
                <React.Fragment key={bc.id}>
                  <span className="text-[var(--text-muted)]">/</span>
                  <button
                    type="button"
                    onClick={() => setCurrentFolderId(bc.id)}
                    className="hover:text-[var(--text-primary)] font-medium cursor-pointer"
                  >
                    {bc.name}
                  </button>
                </React.Fragment>
              ))}
            </div>

            <div className="flex items-center gap-1 flex-wrap">
              {CATEGORY_PILLS.map((pill) => (
                <button
                  key={pill.id}
                  type="button"
                  onClick={() => setCategoryFilter(pill.id)}
                  className={`px-2.5 py-0.5 rounded-full text-[11px] font-medium cursor-pointer transition-colors ${
                    categoryFilter === pill.id
                      ? "bg-[var(--accent-primary)] text-black"
                      : "bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] border border-[var(--border-hairline)]"
                  }`}
                >
                  {pill.label}
                </button>
              ))}
            </div>
          </div>

          {/* Entries Table */}
          <div className="flex-1 min-h-0 overflow-y-auto rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-surface)]">
            {visibleEntries.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center p-8 text-center space-y-2 text-[var(--text-muted)]">
                <ShieldCheck size={34} className="opacity-50" />
                <div className="text-[13.5px] font-medium text-[var(--text-secondary)]">
                  No encrypted files or folders here yet.
                </div>
                <div className="text-[12px]">
                  Click <strong>Encrypt File</strong> or <strong>Encrypt Folder</strong> to lock any
                  video, audio, PDF, image, `.key`, or `.jks` on your chosen drive.
                </div>
              </div>
            ) : (
              <table className="w-full text-left text-[12.5px]">
                <thead className="sticky top-0 bg-[var(--bg-canvas)] border-b border-[var(--border-hairline)] text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
                  <tr>
                    <th className="w-9 px-3 py-2" />
                    <th className="px-2 py-2">Name</th>
                    <th className="px-3 py-2 w-28">Type</th>
                    <th className="px-3 py-2 w-24">Size</th>
                    <th className="px-3 py-2 w-44 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {visibleEntries.map((entry) => (
                    <tr
                      key={entry.id}
                      className="hover:bg-[var(--bg-hover)] transition-colors"
                    >
                      <td className="px-3 py-2">
                        <input
                          type="checkbox"
                          className="accent-[var(--accent-primary)]"
                          checked={selectedIds.has(entry.id)}
                          onChange={() => toggleSelect(entry.id)}
                        />
                      </td>
                      <td className="px-2 py-2">
                        <button
                          type="button"
                          onClick={() =>
                            entry.kind === "folder"
                              ? setCurrentFolderId(entry.id)
                              : setPreviewEntry(entry)
                          }
                          className="flex items-center gap-2 text-left text-[var(--text-primary)] hover:text-[var(--accent-primary)] cursor-pointer max-w-md"
                        >
                          {entryIcon(entry)}
                          <span className="truncate font-medium">{entry.name}</span>
                          {entry.no_copy && <Badge tone="warning">Protected</Badge>}
                        </button>
                      </td>
                      <td className="px-3 py-2 text-[var(--text-secondary)] capitalize">
                        {entry.category}
                      </td>
                      <td className="px-3 py-2 font-secret text-[11.5px] text-[var(--text-secondary)]">
                        {entry.kind === "folder" ? "—" : formatSafeBytes(entry.plain_size)}
                      </td>
                      <td className="px-3 py-2 text-right">
                        <div className="inline-flex items-center gap-0.5">
                          {entry.kind === "file" && (
                            <Button
                              size="sm"
                              variant="ghost"
                              title="Preview"
                              onClick={() => setPreviewEntry(entry)}
                            >
                              <Eye size={14} />
                            </Button>
                          )}
                          {entry.kind === "file" && (
                            <Button
                              size="sm"
                              variant="ghost"
                              title={
                                entry.no_copy
                                  ? "Disable Protected View (No-Copy)"
                                  : "Enable Protected View (No-Copy)"
                              }
                              onClick={() => handleToggleNoCopy(entry, !entry.no_copy)}
                            >
                              {entry.no_copy ? (
                                <ShieldCheck size={14} className="text-[var(--warning)]" />
                              ) : (
                                <ShieldSlash size={14} />
                              )}
                            </Button>
                          )}
                          <Button
                            size="sm"
                            variant="ghost"
                            title="Rename"
                            onClick={() => handleRenameEntry(entry)}
                          >
                            <PencilSimple size={14} />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            title="Decrypt & Export"
                            onClick={() => setExportModalIds([entry.id])}
                          >
                            <Export size={14} />
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* Live Transfer Progress Drawer */}
      {progress && (
        <div className="fixed bottom-4 right-4 z-40 w-80 rounded-[10px] border border-emerald-500/35 bg-[var(--bg-elevated)] p-3.5 shadow-2xl space-y-2">
          <div className="flex items-center justify-between text-[12px]">
            <span className="font-semibold text-[var(--text-primary)] capitalize">
              {progress.phase} ({progress.files_done}/{progress.files_total})
            </span>
            <button
              type="button"
              onClick={() => callIpc("qsafe_cancel_transfer", { opId: progress.op_id }).catch(() => {})}
              className="text-[11px] text-[var(--danger)] hover:underline cursor-pointer"
            >
              Cancel
            </button>
          </div>
          <div className="text-[11px] font-secret text-[var(--text-secondary)] truncate">
            {progress.current_name}
          </div>
          <div className="h-1.5 rounded-full bg-[var(--bg-canvas)] overflow-hidden">
            <div
              className="h-full bg-[var(--accent-primary)] transition-all duration-150"
              style={{
                width: `${
                  progress.bytes_total > 0
                    ? Math.min(100, (progress.bytes_done / progress.bytes_total) * 100)
                    : 100
                }%`,
              }}
            />
          </div>
        </div>
      )}

      {newFolderOpen && (
        <div
          className="fixed inset-0 z-50 bg-black/65 backdrop-blur-xs flex items-center justify-center p-4"
          onKeyDown={(e) => {
            if (e.key === "Escape") setNewFolderOpen(false);
          }}
        >
          <form
            onSubmit={submitNewFolder}
            className="w-full max-w-sm rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-5 space-y-4 shadow-2xl"
          >
            <h3 className="text-[14.5px] font-semibold text-[var(--text-primary)]">
              New Virtual Folder
            </h3>
            <TextInput
              autoFocus
              value={newFolderName}
              onChange={(e) => setNewFolderName(e.target.value)}
              placeholder="e.g. Server Keys"
            />
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => setNewFolderOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={!newFolderName.trim()}>
                Create Folder
              </Button>
            </div>
          </form>
        </div>
      )}

      {renameTarget && (
        <div
          className="fixed inset-0 z-50 bg-black/65 backdrop-blur-xs flex items-center justify-center p-4"
          onKeyDown={(e) => {
            if (e.key === "Escape") setRenameTarget(null);
          }}
        >
          <form
            onSubmit={submitRenameEntry}
            className="w-full max-w-sm rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-5 space-y-4 shadow-2xl"
          >
            <h3 className="text-[14.5px] font-semibold text-[var(--text-primary)] truncate">
              Rename '{renameTarget.name}'
            </h3>
            <TextInput
              autoFocus
              value={renameValue}
              onChange={(e) => setRenameValue(e.target.value)}
            />
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => setRenameTarget(null)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={!renameValue.trim()}>
                Save Name
              </Button>
            </div>
          </form>
        </div>
      )}

      {confirmDeleteOpen && (
        <div
          className="fixed inset-0 z-50 bg-black/65 backdrop-blur-xs flex items-center justify-center p-4"
          onKeyDown={(e) => {
            if (e.key === "Escape") setConfirmDeleteOpen(false);
          }}
        >
          <div className="w-full max-w-sm rounded-[12px] border border-red-500/35 bg-[var(--bg-surface)] p-5 space-y-4 shadow-2xl">
            <h3 className="text-[14.5px] font-semibold text-[var(--danger)]">
              Delete {selectedIds.size} item(s)?
            </h3>
            <p className="text-[12.5px] text-[var(--text-secondary)]">
              Selected encrypted items (and any files inside selected folders) will be permanently
              removed from this Quantum Safe and its linked mirror.
            </p>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => setConfirmDeleteOpen(false)}>
                Cancel
              </Button>
              <Button type="button" variant="primary" onClick={submitDeleteSelected}>
                Delete Permanently
              </Button>
            </div>
          </div>
        </div>
      )}

      {selectedSafe && (
        <>
          <EncryptModal
            open={encryptModalMode !== null}
            safePath={selectedSafe.path}
            initialMode={encryptModalMode ?? "files"}
            onClose={() => setEncryptModalMode(null)}
            onStart={handleEncryptStart}
          />
          <ExportModal
            open={exportModalIds !== null}
            itemCount={exportModalIds?.length ?? 0}
            onClose={() => setExportModalIds(null)}
            onExport={handleExportStart}
          />
          <PreviewModal
            safeId={selectedSafe.safe_id}
            entry={previewEntry}
            onClose={() => setPreviewEntry(null)}
            onExportOne={(ent) => setExportModalIds([ent.id])}
            onLockSafe={handleLock}
            onToggleNoCopy={handleToggleNoCopy}
          />
          <ShieldPanel
            open={shieldOpen}
            safe={selectedSafe}
            tamperEvents={tamperEvents}
            onClose={() => setShieldOpen(false)}
            onUpdated={() => refreshRegistry(selectedSafe.safe_id)}
            onEjected={() => refreshRegistry(selectedSafe.safe_id)}
            onRemoved={() => {
              setPreviewEntry(null);
              setSelectedSafeId(null);
              setEntries([]);
              setCurrentFolderId(null);
              setSelectedIds(new Set());
              setTamperEvents([]);
              refreshRegistry();
            }}
            onAlertsCleared={() => {
              setTamperEvents([]);
              refreshRegistry(selectedSafe.safe_id);
            }}
          />
        </>
      )}
    </div>
  );
};
