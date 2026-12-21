import React, { useEffect, useMemo, useState } from "react";
import { Copy, Key, Lock, MagnifyingGlass, NotePencil, ShieldCheck } from "@phosphor-icons/react";
import { callIpc, type NoteSummary, type PasswordSummary } from "../lib/ipc";

export type WorkspaceId =
  | "passwords"
  | "cards"
  | "identities"
  | "notes"
  | "files"
  | "quantum-safe"
  | "backup-codes"
  | "health"
  | "generator"
  | "ai"
  | "share"
  | "export"
  | "sync"
  | "settings";

interface PaletteItem {
  id: string;
  label: string;
  hint: string;
  kind: "nav" | "login" | "copy" | "note" | "action";
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onNavigate: (ws: WorkspaceId) => void;
  onOpenPassword: (id: number) => void;
  onOpenNote: (id: number) => void;
  onLockVault: () => void;
}

const WORKSPACE_LABELS: { id: WorkspaceId; label: string }[] = [
  { id: "passwords", label: "Passwords" },
  { id: "cards", label: "Cards & Banking" },
  { id: "identities", label: "Identities & Wi-Fi" },
  { id: "notes", label: "Secure Notes" },
  { id: "files", label: "Vault Files Locker" },
  { id: "quantum-safe", label: "Quantum Safe (External Vault)" },
  { id: "backup-codes", label: "2FA Backup Codes" },
  { id: "health", label: "Health Dashboard" },
  { id: "generator", label: "Password Generator" },
  { id: "ai", label: "AI Security Assistant" },
  { id: "share", label: "Secure Share" },
  { id: "export", label: "Export & Decrypt" },
  { id: "sync", label: "Cloud Sync" },
  { id: "settings", label: "Settings & 2FA" },
];

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  open,
  onClose,
  onNavigate,
  onOpenPassword,
  onOpenNote,
  onLockVault,
}) => {
  const [query, setQuery] = useState("");
  const [passwords, setPasswords] = useState<PasswordSummary[]>([]);
  const [notes, setNotes] = useState<NoteSummary[]>([]);
  const [activeIndex, setActiveIndex] = useState(0);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setActiveIndex(0);
    Promise.all([
      callIpc<PasswordSummary[]>("passwords_list", { query: null }),
      callIpc<NoteSummary[]>("notes_list", { query: null }),
    ])
      .then(([p, n]) => {
        setPasswords(p);
        setNotes(n);
      })
      .catch(() => {});
  }, [open]);

  const results = useMemo<PaletteItem[]>(() => {
    const q = query.trim().toLowerCase();
    const list: PaletteItem[] = [];

    // Direct commands
    if (!q || "lock vault".includes(q)) {
      list.push({
        id: "act-lock",
        label: "Lock Vault Immediately",
        hint: "Ctrl+L",
        kind: "action",
        run: () => {
          onLockVault();
          onClose();
        },
      });
    }

    for (const ws of WORKSPACE_LABELS) {
      if (!q || ws.label.toLowerCase().includes(q) || `go ${ws.id}`.includes(q)) {
        list.push({
          id: `go-${ws.id}`,
          label: `Go to ${ws.label}`,
          hint: "Workspace",
          kind: "nav",
          run: () => {
            onNavigate(ws.id);
            onClose();
          },
        });
      }
    }

    const copyMode = q.startsWith("copy ");
    const entryQuery = copyMode ? q.slice(5).trim() : q.startsWith(">") ? q.slice(1).trim() : q;

    for (const p of passwords) {
      if (
        !entryQuery ||
        p.website.toLowerCase().includes(entryQuery) ||
        p.username.toLowerCase().includes(entryQuery)
      ) {
        if (copyMode) {
          list.push({
            id: `copy-${p.id}`,
            label: `Copy password for ${p.website}`,
            hint: p.username,
            kind: "copy",
            run: () => {
              callIpc("passwords_copy", { id: p.id });
              onClose();
            },
          });
        } else {
          list.push({
            id: `pwd-${p.id}`,
            label: p.website,
            hint: p.username,
            kind: "login",
            run: () => {
              onOpenPassword(p.id);
              onClose();
            },
          });
        }
      }
    }

    if (!copyMode) {
      for (const n of notes) {
        if (!entryQuery || n.title.toLowerCase().includes(entryQuery)) {
          list.push({
            id: `note-${n.id}`,
            label: n.title,
            hint: "Secure Note",
            kind: "note",
            run: () => {
              onOpenNote(n.id);
              onClose();
            },
          });
        }
      }
    }

    return list.slice(0, 14);
  }, [query, passwords, notes]);

  if (!open) return null;

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      onClose();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setActiveIndex((i) => Math.min(results.length - 1, i + 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActiveIndex((i) => Math.max(0, i - 1));
    } else if (e.key === "Enter" && results[activeIndex]) {
      e.preventDefault();
      results[activeIndex].run();
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-[14vh] bg-black/55 backdrop-blur-xs p-4"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        onKeyDown={handleKeyDown}
        className="w-full max-w-[560px] rounded-[12px] bg-[var(--bg-elevated)] border border-[var(--border-hairline)] shadow-2xl overflow-hidden"
      >
        <div className="flex items-center gap-2.5 px-4 py-3 border-b border-[var(--border-hairline)]">
          <MagnifyingGlass size={16} className="text-[var(--text-secondary)] shrink-0" />
          <input
            autoFocus
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            placeholder="Jump to login, 'copy github', 'go health', or 'lock'…"
            className="w-full bg-transparent text-[13.5px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none"
          />
          <span className="text-[11px] font-secret text-[var(--text-muted)]">ESC</span>
        </div>
        <div className="max-h-[340px] overflow-y-auto p-1.5">
          {results.length === 0 ? (
            <div className="px-4 py-6 text-center text-[12px] text-[var(--text-muted)]">
              No matching commands or vault items.
            </div>
          ) : (
            results.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                onClick={item.run}
                onMouseEnter={() => setActiveIndex(idx)}
                className={`w-full flex items-center justify-between px-3 py-2 rounded-[8px] text-left cursor-pointer ${
                  idx === activeIndex
                    ? "bg-[var(--bg-selected)] text-[var(--text-primary)]"
                    : "text-[var(--text-secondary)] hover:bg-[var(--bg-hover)]"
                }`}
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  {item.kind === "copy" ? (
                    <Copy size={15} className="text-[var(--accent-primary)]" />
                  ) : item.kind === "login" ? (
                    <Key size={15} />
                  ) : item.kind === "note" ? (
                    <NotePencil size={15} />
                  ) : item.kind === "action" ? (
                    <Lock size={15} className="text-[var(--warning)]" />
                  ) : (
                    <ShieldCheck size={15} />
                  )}
                  <span className="truncate text-[13px] font-medium text-[var(--text-primary)]">
                    {item.label}
                  </span>
                </div>
                <span className="text-[11px] text-[var(--text-muted)] ml-3 shrink-0">
                  {item.hint}
                </span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
};
