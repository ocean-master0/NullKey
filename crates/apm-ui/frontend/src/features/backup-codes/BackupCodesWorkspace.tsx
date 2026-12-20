import React, { useEffect, useRef, useState } from "react";
import { Check, Copy, Keyhole, Plus, Trash } from "@phosphor-icons/react";
import {
  Badge,
  Button,
  EmptyState,
  FieldLabel,
  Modal,
  TextArea,
  TextInput,
} from "../../components/UiPrimitives";
import {
  callIpc,
  parseIpcError,
  type BackupPlatformSummary,
  type DecryptedBackupCode,
} from "../../lib/ipc";

export const BackupCodesWorkspace: React.FC = () => {
  const [platforms, setPlatforms] = useState<BackupPlatformSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [codes, setCodes] = useState<DecryptedBackupCode[]>([]);

  const [createOpen, setCreateOpen] = useState(false);
  const [addOpen, setAddOpen] = useState(false);
  const [platformName, setPlatformName] = useState("");
  const [rawCodes, setRawCodes] = useState("");
  const [modalError, setModalError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const savingRef = useRef(false);

  const loadPlatforms = async () => {
    try {
      const list = await callIpc<BackupPlatformSummary[]>("backup_codes_list_platforms");
      setPlatforms(list);
      if (list.length > 0 && !selectedId) {
        setSelectedId(list[0].platform_id);
      }
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const loadCodes = async (pid: string) => {
    try {
      const list = await callIpc<DecryptedBackupCode[]>("backup_codes_list_codes", {
        platformId: pid,
      });
      setCodes(list);
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  useEffect(() => {
    loadPlatforms();
  }, []);

  useEffect(() => {
    if (selectedId) loadCodes(selectedId);
    else setCodes([]);
  }, [selectedId]);

  const parseCodeLines = (text: string) =>
    text
      .split(/[\n,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (savingRef.current) return;
    savingRef.current = true;
    setSaving(true);
    setModalError(null);
    setError(null);
    try {
      const pid = await callIpc<string>("backup_codes_create_platform", {
        platformName,
        codes: parseCodeLines(rawCodes),
        passwordId: null,
      });
      setCreateOpen(false);
      setPlatformName("");
      setRawCodes("");
      setModalError(null);
      await loadPlatforms();
      setSelectedId(pid);
    } catch (err) {
      setModalError(parseIpcError(err).message);
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  };

  const handleAddMore = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedId || savingRef.current) return;
    savingRef.current = true;
    setSaving(true);
    setModalError(null);
    setError(null);
    try {
      await callIpc("backup_codes_add", {
        platformId: selectedId,
        codes: parseCodeLines(rawCodes),
      });
      setAddOpen(false);
      setRawCodes("");
      setModalError(null);
      await loadPlatforms();
      await loadCodes(selectedId);
    } catch (err) {
      setModalError(parseIpcError(err).message);
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  };

  const handleToggle = async (code: DecryptedBackupCode) => {
    setError(null);
    try {
      await callIpc("backup_codes_toggle_used", { codeId: code.id, isUsed: !code.is_used });
      await loadPlatforms();
      if (selectedId) await loadCodes(selectedId);
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const handleDeletePlatform = async () => {
    if (!selectedId) return;
    setError(null);
    try {
      await callIpc("backup_codes_delete_platform", { platformId: selectedId });
      setSelectedId(null);
      await loadPlatforms();
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const currentPlatform = platforms.find((p) => p.platform_id === selectedId);

  return (
    <div className="flex h-full min-h-0">
      <div className="w-[330px] shrink-0 border-r border-[var(--border-hairline)] bg-[var(--bg-surface)] flex flex-col min-h-0">
        <div className="p-3.5 border-b border-[var(--border-hairline)] flex items-center justify-between">
          <h2 className="text-[14.5px] font-semibold text-[var(--text-primary)]">
            Backup Platforms
          </h2>
          <Button
            size="sm"
            variant="primary"
            onClick={() => {
              setModalError(null);
              setCreateOpen(true);
            }}
          >
            <Plus size={14} weight="bold" />
            Add
          </Button>
        </div>
        <div className="flex-1 overflow-y-auto p-1.5 space-y-0.5">
          {platforms.map((p) => (
            <button
              key={p.platform_id}
              type="button"
              onClick={() => setSelectedId(p.platform_id)}
              className={`w-full flex items-center justify-between px-3 py-2.5 rounded-[8px] text-left cursor-pointer ${
                selectedId === p.platform_id
                  ? "bg-[var(--bg-selected)] border border-emerald-500/25"
                  : "hover:bg-[var(--bg-hover)] border border-transparent"
              }`}
            >
              <span className="truncate text-[13px] font-medium text-[var(--text-primary)]">
                {p.platform_name}
              </span>
              <Badge tone={p.remaining > 0 ? "emerald" : "warning"}>
                {p.remaining}/{p.total}
              </Badge>
            </button>
          ))}
          {platforms.length === 0 && (
            <div className="p-4 text-center text-[12px] text-[var(--text-muted)]">
              No recovery code platforms yet.
            </div>
          )}
        </div>
      </div>

      <div className="flex-1 bg-[var(--bg-canvas)] overflow-y-auto min-h-0">
        {!currentPlatform ? (
          <EmptyState
            icon={<Keyhole size={22} weight="duotone" />}
            title="Store 2FA recovery codes safely"
            description="Keep one-time recovery codes grouped by service, track used vs remaining codes, and copy with 30s auto-clear."
            action={
              <Button
                variant="primary"
                onClick={() => {
                  setModalError(null);
                  setCreateOpen(true);
                }}
              >
                <Plus size={14} weight="bold" />
                Add Platform Codes
              </Button>
            }
          />
        ) : (
          <div className="w-full px-7 py-6 space-y-5">
            <div className="flex items-center justify-between border-b border-[var(--border-hairline)] pb-4">
              <div>
                <h2 className="text-[20px] font-semibold text-[var(--text-primary)]">
                  {currentPlatform.platform_name}
                </h2>
                <p className="text-[13px] text-[var(--text-secondary)]">
                  {currentPlatform.remaining} available · {currentPlatform.used} used
                </p>
              </div>
              <div className="flex gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    setModalError(null);
                    setAddOpen(true);
                  }}
                >
                  <Plus size={14} />
                  Add Codes
                </Button>
                <Button size="sm" variant="danger" onClick={handleDeletePlatform}>
                  <Trash size={14} />
                  Delete Platform
                </Button>
              </div>
            </div>

            {error && (
              <div className="rounded-[8px] border border-red-500/25 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)]">
                {error}
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {codes.map((c) => (
                <div
                  key={c.id}
                  className={`flex items-center justify-between gap-3 rounded-[8px] border px-3.5 py-2.5 ${
                    c.is_used
                      ? "bg-[var(--bg-canvas)] border-[var(--border-hairline)] opacity-55"
                      : "bg-[var(--bg-surface)] border-[var(--border-hairline)]"
                  }`}
                >
                  <span
                    className={`font-secret text-[13px] selectable ${
                      c.is_used ? "line-through text-[var(--text-muted)]" : "text-[var(--text-primary)]"
                    }`}
                  >
                    {c.code}
                  </span>
                  <div className="flex items-center gap-1">
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() =>
                        callIpc("backup_codes_copy", {
                          platformId: currentPlatform.platform_id,
                          codeId: c.id,
                        }).catch((err) => setError(parseIpcError(err).message))
                      }
                      title="Copy code (30s auto-clear)"
                    >
                      <Copy size={14} />
                    </Button>
                    <Button
                      size="sm"
                      variant={c.is_used ? "secondary" : "ghost"}
                      onClick={() => handleToggle(c)}
                    >
                      <Check size={14} />
                      {c.is_used ? "Used" : "Mark Used"}
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      <Modal
        open={createOpen}
        onClose={() => {
          setCreateOpen(false);
          setRawCodes("");
          setModalError(null);
        }}
        title="New Backup Codes Platform"
      >
        <form onSubmit={handleCreate} className="space-y-4">
          {modalError && (
            <div className="rounded-[8px] border border-red-500/25 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)] break-words">
              {modalError}
            </div>
          )}
          <div>
            <FieldLabel htmlFor="bc-plat">Platform Name</FieldLabel>
            <TextInput
              id="bc-plat"
              placeholder="GitHub, Google, Cloudflare…"
              value={platformName}
              onChange={(e) => setPlatformName(e.target.value)}
            />
          </div>
          <div>
            <FieldLabel htmlFor="bc-codes">Recovery Codes (one per line or comma-separated)</FieldLabel>
            <TextArea
              id="bc-codes"
              rows={6}
              className="font-secret text-[12px]"
              placeholder={"abcd-1234\nefgh-5678"}
              value={rawCodes}
              onChange={(e) => setRawCodes(e.target.value)}
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button
              type="button"
              variant="ghost"
              onClick={() => {
                setCreateOpen(false);
                setRawCodes("");
                setModalError(null);
              }}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              variant="primary"
              disabled={saving || !platformName.trim() || !rawCodes.trim()}
            >
              {saving ? "Encrypting…" : "Encrypt & Save"}
            </Button>
          </div>
        </form>
      </Modal>

      <Modal
        open={addOpen}
        onClose={() => {
          setAddOpen(false);
          setRawCodes("");
          setModalError(null);
        }}
        title="Append Backup Codes"
      >
        <form onSubmit={handleAddMore} className="space-y-4">
          {modalError && (
            <div className="rounded-[8px] border border-red-500/25 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)] break-words">
              {modalError}
            </div>
          )}
          <TextArea
            rows={5}
            className="font-secret text-[12px]"
            placeholder={"ijkl-9012\nmnop-3456"}
            value={rawCodes}
            onChange={(e) => setRawCodes(e.target.value)}
          />
          <div className="flex justify-end gap-2">
            <Button
              type="button"
              variant="ghost"
              onClick={() => {
                setAddOpen(false);
                setRawCodes("");
                setModalError(null);
              }}
            >
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={saving || !rawCodes.trim()}>
              {saving ? "Adding…" : "Add Codes"}
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
