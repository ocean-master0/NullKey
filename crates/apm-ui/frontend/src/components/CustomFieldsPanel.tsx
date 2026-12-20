import React, { useEffect, useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  Copy,
  Eye,
  EyeSlash,
  Plus,
  ShieldCheck,
  Tag,
  Trash,
} from "@phosphor-icons/react";
import { Badge, Button, TextInput } from "./UiPrimitives";
import {
  callIpc,
  parseIpcError,
  type CustomFieldSaveItem,
  type CustomFieldType,
  type CustomFieldView,
  type LiveTotpCodeView,
} from "../lib/ipc";

interface CustomFieldsPanelProps {
  parentKind: "password" | "note" | "card" | "identity";
  parentId: string;
}

const FIELD_TYPES: { id: CustomFieldType; label: string }[] = [
  { id: "text", label: "Text" },
  { id: "hidden", label: "Hidden Secret" },
  { id: "totp", label: "TOTP (2FA)" },
  { id: "date", label: "Date" },
  { id: "url", label: "URL" },
];

export const CustomFieldsPanel: React.FC<CustomFieldsPanelProps> = ({
  parentKind,
  parentId,
}) => {
  const [fields, setFields] = useState<CustomFieldView[]>([]);
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const [otpMap, setOtpMap] = useState<Record<string, LiveTotpCodeView>>({});
  const [editing, setEditing] = useState(false);
  const [drafts, setDrafts] = useState<CustomFieldSaveItem[]>([]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const load = async (cancelled: () => boolean) => {
    try {
      const list = await callIpc<CustomFieldView[]>("custom_fields_list", {
        parentKind,
        parentId,
      });
      if (cancelled()) return;
      setFields(list);
      setRevealed({});
      setOtpMap({});
      setEditing(false);
      setErr(null);
    } catch (e2) {
      if (!cancelled()) setErr(parseIpcError(e2).message);
    }
  };

  useEffect(() => {
    let isCancelled = false;
    setFields([]);
    setRevealed({});
    setOtpMap({});
    setEditing(false);
    load(() => isCancelled);
    return () => {
      isCancelled = true;
    };
  }, [parentKind, parentId]);

  const totpKey = fields
    .filter((f) => f.field_type === "totp")
    .map((f) => f.id)
    .join(",");

  useEffect(() => {
    if (!totpKey || editing) return;
    let active = true;
    const totpFields = fields.filter((f) => f.field_type === "totp");
    const refreshAll = async () => {
      const next: Record<string, LiveTotpCodeView> = {};
      for (const f of totpFields) {
        try {
          const otp = await callIpc<LiveTotpCodeView>("custom_fields_live_otp", {
            parentKind,
            parentId,
            fieldId: f.id,
          });
          next[f.id] = otp;
        } catch {
          // Skip invalid or deleted field cleanly.
        }
      }
      if (active) setOtpMap(next);
    };
    refreshAll();
    const timer = window.setInterval(refreshAll, 1000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [parentKind, parentId, totpKey, editing]);

  const startEdit = () => {
    setDrafts(
      fields.map((f) => ({
        label: f.label,
        value: f.value,
        field_type: f.field_type,
      })),
    );
    setErr(null);
    setEditing(true);
  };

  const addDraft = () => {
    setDrafts((prev) => [...prev, { label: "", value: "", field_type: "text" }]);
  };

  const moveDraft = (idx: number, dir: -1 | 1) => {
    setDrafts((prev) => {
      const target = idx + dir;
      if (target < 0 || target >= prev.length) return prev;
      const copy = [...prev];
      const [item] = copy.splice(idx, 1);
      copy.splice(target, 0, item);
      return copy;
    });
  };

  const saveDrafts = async () => {
    setErr(null);
    const blankRowIdx = drafts.findIndex((d) => d.label.trim().length === 0);
    if (blankRowIdx !== -1) {
      setErr(`Custom field row #${blankRowIdx + 1} needs a label (or remove the blank row before saving).`);
      return;
    }
    setBusy(true);
    try {
      const cleaned = drafts.map((d) => ({ ...d, label: d.label.trim() }));
      const saved = await callIpc<CustomFieldView[]>("custom_fields_save", {
        parentKind,
        parentId,
        fields: cleaned,
      });
      setFields(saved);
      setEditing(false);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    } finally {
      setBusy(false);
    }
  };

  const handleCopy = async (label: string) => {
    setErr(null);
    try {
      await callIpc("custom_fields_copy", {
        parentKind,
        parentId,
        label,
      });
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  return (
    <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Tag size={15} className="text-[var(--accent-primary)]" />
          <span className="text-[12.5px] font-semibold text-[var(--text-primary)]">
            Custom Fields ({fields.length})
          </span>
        </div>
        {!editing ? (
          <Button size="sm" variant="secondary" onClick={startEdit}>
            <Plus size={13} />
            {fields.length === 0 ? "Add Custom Field" : "Manage Fields"}
          </Button>
        ) : (
          <div className="flex items-center gap-1.5">
            <Button size="sm" variant="secondary" onClick={addDraft} disabled={busy}>
              <Plus size={13} />
              Add Row
            </Button>
            <Button size="sm" variant="primary" onClick={saveDrafts} disabled={busy}>
              {busy ? "Saving…" : "Save Fields"}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setEditing(false)} disabled={busy}>
              Cancel
            </Button>
          </div>
        )}
      </div>

      {err && (
        <div className="rounded-[6px] border border-red-500/25 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)] break-words">
          {err}
        </div>
      )}

      {editing ? (
        drafts.length === 0 ? (
          <div className="rounded-[6px] border border-dashed border-[var(--border-hairline)] px-3 py-4 text-center text-[12px] text-[var(--text-muted)]">
            No custom fields. Click &ldquo;Add Row&rdquo; to attach PINs, security answers, dates, or secondary 2FA codes.
          </div>
        ) : (
          <div className="space-y-2.5">
            {drafts.map((d, idx) => (
              <div
                key={idx}
                className="rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-2.5 grid grid-cols-1 md:grid-cols-12 gap-2 items-center"
              >
                <div className="md:col-span-4">
                  <TextInput
                    placeholder="Field label (e.g. ATM PIN)"
                    value={d.label}
                    onChange={(e) =>
                      setDrafts((prev) =>
                        prev.map((row, i) => (i === idx ? { ...row, label: e.target.value } : row)),
                      )
                    }
                  />
                </div>
                <div className="md:col-span-3">
                  <select
                    value={d.field_type}
                    onChange={(e) =>
                      setDrafts((prev) =>
                        prev.map((row, i) =>
                          i === idx
                            ? { ...row, field_type: e.target.value as CustomFieldType }
                            : row,
                        ),
                      )
                    }
                    className="w-full rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-2.5 py-2 text-[12.5px] text-[var(--text-primary)]"
                  >
                    {FIELD_TYPES.map((t) => (
                      <option key={t.id} value={t.id}>
                        {t.label}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="md:col-span-3">
                  <TextInput
                    type={d.field_type === "hidden" || d.field_type === "totp" ? "password" : d.field_type === "date" ? "date" : "text"}
                    placeholder={
                      d.field_type === "totp"
                        ? "Base32 or otpauth://"
                        : d.field_type === "url"
                          ? "https://..."
                          : "Value"
                    }
                    value={d.value}
                    onChange={(e) =>
                      setDrafts((prev) =>
                        prev.map((row, i) => (i === idx ? { ...row, value: e.target.value } : row)),
                      )
                    }
                  />
                </div>
                <div className="md:col-span-2 flex items-center justify-end gap-1">
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    disabled={idx === 0}
                    onClick={() => moveDraft(idx, -1)}
                    aria-label="Move up"
                  >
                    <ArrowUp size={13} />
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    disabled={idx === drafts.length - 1}
                    onClick={() => moveDraft(idx, 1)}
                    aria-label="Move down"
                  >
                    <ArrowDown size={13} />
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    onClick={() => setDrafts((prev) => prev.filter((_, i) => i !== idx))}
                    aria-label="Remove field"
                  >
                    <Trash size={13} className="text-[var(--danger)]" />
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )
      ) : fields.length === 0 ? (
        <div className="text-[12px] text-[var(--text-muted)]">
          No custom fields attached yet (supports encrypted hidden secrets, extra 2FA OTPs, dates, and URLs).
        </div>
      ) : (
        <div className="divide-y divide-[var(--border-hairline)]">
          {fields.map((f) => {
            const isHidden = f.field_type === "hidden" || f.field_type === "totp";
            const isShown = Boolean(revealed[f.id]);
            const liveOtp = otpMap[f.id];

            return (
              <div
                key={f.id}
                className="py-2.5 flex flex-wrap items-center justify-between gap-2 text-[12.5px]"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-[var(--text-secondary)]">{f.label}</span>
                    <Badge tone="neutral">{f.field_type.toUpperCase()}</Badge>
                  </div>
                  {f.field_type === "totp" ? (
                    <div className="mt-1 flex items-center gap-2">
                      <ShieldCheck size={14} className="text-[var(--accent-primary)]" />
                      <span className="font-secret text-[15px] tracking-widest font-semibold text-[var(--accent-primary)]">
                        {liveOtp ? liveOtp.code : "------"}
                      </span>
                      {liveOtp && (
                        <Badge tone={liveOtp.remaining_seconds <= 5 ? "danger" : "emerald"}>
                          {liveOtp.remaining_seconds}s
                        </Badge>
                      )}
                    </div>
                  ) : (
                    <div className="mt-0.5 font-secret text-[13px] text-[var(--text-primary)] break-all selectable">
                      {isHidden && !isShown ? "••••••••••••" : f.value || "—"}
                    </div>
                  )}
                </div>

                <div className="flex items-center gap-1.5 shrink-0">
                  {f.field_type === "hidden" && (
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() =>
                        setRevealed((prev) => ({ ...prev, [f.id]: !prev[f.id] }))
                      }
                    >
                      {isShown ? <EyeSlash size={13} /> : <Eye size={13} />}
                      {isShown ? "Hide" : "Reveal"}
                    </Button>
                  )}
                  <Button size="sm" variant="secondary" onClick={() => handleCopy(f.label)}>
                    <Copy size={13} />
                    {f.field_type === "totp" ? "Copy OTP" : "Copy"}
                  </Button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
