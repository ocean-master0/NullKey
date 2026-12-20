import React, { useEffect, useRef, useState } from "react";
import { Copy, MagnifyingGlass, NotePencil, PencilSimple, Plus, Trash } from "@phosphor-icons/react";
import {
  Button,
  EmptyState,
  FieldLabel,
  TextArea,
  TextInput,
} from "../../components/UiPrimitives";
import { callIpc, parseIpcError, type DecryptedNoteView, type NoteSummary } from "../../lib/ipc";
import { CustomFieldsPanel } from "../../components/CustomFieldsPanel";

interface NotesWorkspaceProps {
  selectedId: number | null;
  onSelectId: (id: number | null) => void;
}

export const NotesWorkspace: React.FC<NotesWorkspaceProps> = ({ selectedId, onSelectId }) => {
  const [notes, setNotes] = useState<NoteSummary[]>([]);
  const [query, setQuery] = useState("");
  const [detail, setDetail] = useState<DecryptedNoteView | null>(null);
  const [editing, setEditing] = useState(false);
  const [editingId, setEditingId] = useState<number | null>(null);
  const [title, setTitle] = useState("");
  const [content, setContent] = useState("");
  const [overwriteConfirm, setOverwriteConfirm] = useState(false);
  const [refreshSeq, setRefreshSeq] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const savingRef = useRef(false);

  const loadList = async (q?: string) => {
    try {
      const list = await callIpc<NoteSummary[]>("notes_list", { query: q ?? query });
      setNotes(list);
      if (list.length > 0 && selectedId === null && !editing) {
        onSelectId(list[0].id);
      }
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  useEffect(() => {
    loadList();
  }, []);

  useEffect(() => {
    const t = setTimeout(() => loadList(query), 120);
    return () => clearTimeout(t);
  }, [query]);

  useEffect(() => {
    let cancelled = false;
    setError(null);
    setDetail(null);
    if (selectedId === null) {
      return;
    }
    callIpc<DecryptedNoteView>("notes_reveal", { id: selectedId })
      .then((n) => {
        if (!cancelled) setDetail(n);
      })
      .catch((err) => {
        if (!cancelled) setError(parseIpcError(err).message);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedId, refreshSeq]);

  const startNew = () => {
    setEditing(true);
    setEditingId(null);
    setTitle("");
    setContent("");
    setOverwriteConfirm(false);
    setError(null);
  };

  const startEdit = () => {
    if (!detail) return;
    setEditing(true);
    setEditingId(detail.id);
    setTitle(detail.title);
    setContent(detail.content);
    setOverwriteConfirm(false);
    setError(null);
  };

  const handleSave = async (forceOverwrite: boolean) => {
    if (savingRef.current) return;
    savingRef.current = true;
    setSaving(true);
    setError(null);
    try {
      const id = await callIpc<number>("notes_save", {
        id: editingId,
        title,
        content,
        overwrite: forceOverwrite,
      });
      setEditing(false);
      setEditingId(null);
      await loadList();
      onSelectId(id);
      setRefreshSeq((n) => n + 1);
    } catch (err) {
      const parsed = parseIpcError(err);
      if (parsed.code === "DUPLICATE_ENTRY") {
        setOverwriteConfirm(true);
        setError("A note with this title already exists. Click 'Confirm Overwrite' to update it.");
      } else {
        setError(parsed.message);
      }
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!detail) return;
    setError(null);
    try {
      await callIpc("notes_delete", { id: detail.id });
      setEditing(false);
      onSelectId(null);
      await loadList();
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  return (
    <div className="flex h-full min-h-0">
      <div className="w-[340px] shrink-0 border-r border-[var(--border-hairline)] bg-[var(--bg-surface)] flex flex-col min-h-0">
        <div className="p-3.5 border-b border-[var(--border-hairline)] space-y-2.5">
          <div className="flex items-center justify-between">
            <h2 className="text-[14.5px] font-semibold text-[var(--text-primary)]">
              Secure Notes <span className="text-[var(--text-muted)] font-normal">({notes.length})</span>
            </h2>
            <Button size="sm" variant="primary" onClick={startNew}>
              <Plus size={14} weight="bold" />
              New
            </Button>
          </div>
          <div className="relative">
            <MagnifyingGlass
              size={14}
              className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)]"
            />
            <TextInput
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter notes…"
              className="pl-8 py-1.5 text-[12px]"
            />
          </div>
        </div>
        <div className="flex-1 overflow-y-auto p-1.5 space-y-0.5">
          {notes.map((n) => {
            const active = selectedId === n.id && !editing;
            return (
              <button
                key={n.id}
                type="button"
                onClick={() => {
                  setEditing(false);
                  onSelectId(n.id);
                }}
                className={`w-full px-3 py-2.5 rounded-[8px] text-left transition-colors cursor-pointer ${
                  active
                    ? "bg-[var(--bg-selected)] border border-emerald-500/25"
                    : "hover:bg-[var(--bg-hover)] border border-transparent"
                }`}
              >
                <div className="truncate text-[13px] font-medium text-[var(--text-primary)]">{n.title}</div>
                <div className="truncate text-[11px] text-[var(--text-muted)]">{n.updated_at}</div>
              </button>
            );
          })}
          {notes.length === 0 && (
            <div className="p-4 text-center text-[12px] text-[var(--text-muted)]">No secure notes yet.</div>
          )}
        </div>
      </div>

      <div className="flex-1 bg-[var(--bg-canvas)] overflow-y-auto min-h-0">
        {editing ? (
          <div className="w-full px-7 py-6 space-y-4">
            <div className="flex items-center justify-between border-b border-[var(--border-hairline)] pb-4">
              <h2 className="text-[19px] font-semibold text-[var(--text-primary)]">
                {editingId !== null || overwriteConfirm ? "Edit Secure Note" : "New Secure Note"}
              </h2>
              <Button variant="ghost" onClick={() => setEditing(false)}>
                Cancel
              </Button>
            </div>
            {error && (
              <div className="rounded-[8px] border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[12px] text-[var(--warning)]">
                {error}
              </div>
            )}
            <div>
              <FieldLabel htmlFor="note-title">Title</FieldLabel>
              <TextInput
                id="note-title"
                value={title}
                onChange={(e) => {
                  setTitle(e.target.value);
                  setOverwriteConfirm(false);
                }}
                placeholder="SSH Keys, Seed Phrase, Recovery Info…"
              />
            </div>
            <div>
              <FieldLabel htmlFor="note-body">Encrypted Content</FieldLabel>
              <TextArea
                id="note-body"
                rows={12}
                className="font-secret text-[12px]"
                value={content}
                onChange={(e) => setContent(e.target.value)}
                placeholder="Stored with 0x03 XChaCha20-Poly1305 AEAD…"
              />
            </div>
            <div className="flex justify-end gap-2">
              {overwriteConfirm ? (
                <Button variant="primary" onClick={() => handleSave(true)} disabled={saving}>
                  {saving ? "Saving…" : "Confirm Overwrite"}
                </Button>
              ) : (
                <Button
                  variant="primary"
                  onClick={() => handleSave(false)}
                  disabled={saving || !title.trim()}
                >
                  {saving ? "Saving…" : "Save Note"}
                </Button>
              )}
            </div>
          </div>
        ) : !detail ? (
          <div className="h-full flex flex-col">
            {error && (
              <div className="mx-7 mt-6 rounded-[8px] border border-red-500/25 bg-red-500/10 px-3.5 py-2.5 text-[12px] text-[var(--danger)] break-words">
                {error}
              </div>
            )}
            <div className="flex-1 min-h-0">
              <EmptyState
                icon={<NotePencil size={22} weight="duotone" />}
                title="Select a secure note"
                description="Keep recovery phrases, API secrets, and sensitive text encrypted under your Post-Quantum VaultDEK."
                action={
                  <Button variant="primary" onClick={startNew}>
                    <Plus size={14} weight="bold" />
                    Create Secure Note
                  </Button>
                }
              />
            </div>
          </div>
        ) : (
          <div className="w-full px-7 py-6 space-y-5">
            {error && (
              <div className="rounded-[8px] border border-red-500/25 bg-red-500/10 px-3.5 py-2.5 text-[12px] text-[var(--danger)] break-words">
                {error}
              </div>
            )}
            <div className="flex items-center justify-between border-b border-[var(--border-hairline)] pb-4">
              <div>
                <h2 className="text-[20px] font-semibold text-[var(--text-primary)]">{detail.title}</h2>
                <p className="text-[12.5px] text-[var(--text-secondary)]">Updated {detail.updated_at}</p>
              </div>
              <div className="flex gap-2">
                <Button
                  size="sm"
                  variant="primary"
                  onClick={() =>
                    callIpc("notes_copy", { id: detail.id }).catch((err) =>
                      setError(parseIpcError(err).message),
                    )
                  }
                >
                  <Copy size={14} />
                  Copy Content
                </Button>
                <Button size="sm" variant="secondary" onClick={startEdit}>
                  <PencilSimple size={14} />
                  Edit
                </Button>
                <Button size="sm" variant="danger" onClick={handleDelete}>
                  <Trash size={14} />
                  Delete
                </Button>
              </div>
            </div>
            <pre className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 font-secret text-[14px] text-[var(--text-primary)] whitespace-pre-wrap break-words selectable leading-relaxed">
              {detail.content || "(Empty note)"}
            </pre>
            <CustomFieldsPanel parentKind="note" parentId={String(detail.id)} />
          </div>
        )}
      </div>
    </div>
  );
};
