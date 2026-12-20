import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  CheckCircle,
  Copy,
  CreditCard,
  Eye,
  EyeSlash,
  MagnifyingGlass,
  PencilSimple,
  Plus,
  Trash,
} from "@phosphor-icons/react";
import { Badge, Button, EmptyState, FieldLabel, TextArea, TextInput } from "../../components/UiPrimitives";
import { CustomFieldsPanel } from "../../components/CustomFieldsPanel";
import {
  callIpc,
  parseIpcError,
  type CardSummary,
  type DecryptedCardView,
} from "../../lib/ipc";

function passesLuhnClient(raw: string): boolean {
  const digits = raw.replace(/[\s-]/g, "");
  if (digits.length < 13 || digits.length > 19 || !/^\d+$/.test(digits)) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = Number(digits[i]);
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

function formatGroupedPan(pan: string): string {
  return pan.replace(/\D/g, "").replace(/(.{4})/g, "$1 ").trim();
}

export const CardsWorkspace: React.FC = () => {
  const [items, setItems] = useState<CardSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<DecryptedCardView | null>(null);
  const [search, setSearch] = useState("");
  const [editing, setEditing] = useState(false);

  const [showPan, setShowPan] = useState(false);
  const [showCvv, setShowCvv] = useState(false);
  const [showPin, setShowPin] = useState(false);

  const [editId, setEditId] = useState<string | null>(null);
  const [title, setTitle] = useState("");
  const [cardholder, setCardholder] = useState("");
  const [number, setNumber] = useState("");
  const [expMonth, setExpMonth] = useState("");
  const [expYear, setExpYear] = useState("");
  const [cvv, setCvv] = useState("");
  const [pin, setPin] = useState("");
  const [notes, setNotes] = useState("");
  const [skipLuhn, setSkipLuhn] = useState(false);
  const [overwriteConfirm, setOverwriteConfirm] = useState(false);

  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const savingRef = useRef(false);

  const loadList = async (q?: string) => {
    const res = await callIpc<CardSummary[]>("cards_list", { query: q || null });
    setItems(res);
    setSelectedId((prev) => (prev && res.some((c) => c.id === prev) ? prev : (res[0]?.id ?? null)));
  };

  useEffect(() => {
    loadList().catch((e2) => setErr(parseIpcError(e2).message));
    return () => setDetail(null);
  }, []);

  useEffect(() => {
    let cancelled = false;
    setDetail(null);
    setShowPan(false);
    setShowCvv(false);
    setShowPin(false);
    if (!selectedId) return;
    callIpc<DecryptedCardView>("cards_reveal", { id: selectedId })
      .then((d) => {
        if (!cancelled) setDetail(d);
      })
      .catch((e2) => {
        if (!cancelled) setErr(parseIpcError(e2).message);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedId]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (c) =>
        c.title.toLowerCase().includes(q) ||
        c.brand.toLowerCase().includes(q) ||
        c.last4.includes(q) ||
        c.cardholder.toLowerCase().includes(q),
    );
  }, [items, search]);

  const startNew = () => {
    setEditId(null);
    setTitle("");
    setCardholder("");
    setNumber("");
    setExpMonth("");
    setExpYear("");
    setCvv("");
    setPin("");
    setNotes("");
    setSkipLuhn(false);
    setOverwriteConfirm(false);
    setErr(null);
    setMsg(null);
    setEditing(true);
  };

  const startEdit = () => {
    if (!detail) return;
    setEditId(detail.id);
    setTitle(detail.title);
    setCardholder(detail.cardholder);
    setNumber(detail.number);
    setExpMonth(detail.exp_month);
    setExpYear(detail.exp_year);
    setCvv(detail.cvv);
    setPin(detail.pin);
    setNotes(detail.notes);
    setSkipLuhn(!passesLuhnClient(detail.number));
    setOverwriteConfirm(false);
    setErr(null);
    setMsg(null);
    setEditing(true);
  };

  const handleSave = async (overwrite: boolean) => {
    if (savingRef.current) return;
    savingRef.current = true;
    setSaving(true);
    setErr(null);
    setMsg(null);
    try {
      const savedId = await callIpc<string>("cards_save", {
        request: {
          id: editId,
          title,
          cardholder,
          number,
          exp_month: expMonth,
          exp_year: expYear,
          cvv,
          pin,
          notes,
          skip_luhn_check: skipLuhn,
          overwrite,
        },
      });
      setEditing(false);
      await loadList(search);
      setSelectedId(savedId);
      const refreshed = await callIpc<DecryptedCardView>("cards_reveal", { id: savedId });
      setDetail(refreshed);
      setMsg("Saved card inside encrypted Post-Quantum Vault.");
    } catch (e2) {
      const parsed = parseIpcError(e2);
      if (parsed.code === "DUPLICATE_ENTRY" && !overwrite) {
        setOverwriteConfirm(true);
      }
      setErr(parsed.message);
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  };

  const handleCopy = async (field: "number" | "cvv" | "pin" | "expiry" | "cardholder") => {
    if (!detail) return;
    setErr(null);
    setMsg(null);
    try {
      const res = await callIpc<{ auto_clear_seconds: number }>("cards_copy_field", {
        id: detail.id,
        field,
      });
      setMsg(`Copied ${field.toUpperCase()} cleanly (Win+V blocked, auto-wipes in ${res.auto_clear_seconds}s).`);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleDelete = async () => {
    if (!detail) return;
    setErr(null);
    try {
      await callIpc<boolean>("cards_delete", { id: detail.id });
      setDetail(null);
      setSelectedId(null);
      await loadList(search);
      setMsg("Card and attached custom fields deleted.");
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const luhnOk = useMemo(() => passesLuhnClient(number), [number]);

  return (
    <div className="h-full flex min-h-0">
      {/* Middle List Pane */}
      <div className="w-[300px] shrink-0 border-r border-[var(--border-hairline)] bg-[var(--bg-sidebar)] flex flex-col min-h-0">
        <div className="p-3.5 border-b border-[var(--border-hairline)] space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-[13px] font-semibold text-[var(--text-primary)]">
              Cards &amp; Banking ({filtered.length})
            </span>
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
              className="pl-8"
              placeholder="Search cards, last 4, brand…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-2 space-y-1">
          {filtered.length === 0 ? (
            <div className="p-4 text-center text-[12px] text-[var(--text-muted)]">
              No bank or payment cards stored yet.
            </div>
          ) : (
            filtered.map((c) => {
              const active = c.id === selectedId && !editing;
              return (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => {
                    setEditing(false);
                    setSelectedId(c.id);
                  }}
                  className={`w-full text-left rounded-[7px] px-3 py-2.5 transition-colors cursor-pointer ${
                    active
                      ? "bg-[var(--bg-selected)] border border-emerald-500/35"
                      : "hover:bg-[var(--bg-hover)] border border-transparent"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[13.5px] font-medium text-[var(--text-primary)] truncate">
                      {c.title}
                    </span>
                    <Badge tone="neutral">{c.brand}</Badge>
                  </div>
                  <div className="flex items-center justify-between gap-2 mt-1 text-[11.5px] text-[var(--text-secondary)] font-secret">
                    <span>•••• {c.last4}</span>
                    <span>
                      {c.exp_month}/{c.exp_year.slice(-2)}
                    </span>
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>

      {/* Right Inspector / Editor Pane */}
      <div className="flex-1 bg-[var(--bg-canvas)] overflow-y-auto min-h-0">
        {editing ? (
          <div className="w-full px-7 py-6 space-y-4">
            <div className="flex items-center justify-between border-b border-[var(--border-hairline)] pb-4">
              <h2 className="text-[19px] font-semibold text-[var(--text-primary)]">
                {editId ? "Edit Payment Card" : "New Bank / Payment Card"}
              </h2>
              <Button variant="ghost" onClick={() => setEditing(false)}>
                Cancel
              </Button>
            </div>

            {err && (
              <div className="rounded-[8px] border border-red-500/25 bg-red-500/10 px-3.5 py-2.5 text-[12px] text-[var(--danger)] break-words">
                {err}
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <FieldLabel htmlFor="card-title">Card Label / Bank Name</FieldLabel>
                <TextInput
                  id="card-title"
                  placeholder="HDFC Regalia Corporate"
                  value={title}
                  onChange={(e) => {
                    setTitle(e.target.value);
                    setOverwriteConfirm(false);
                  }}
                />
              </div>
              <div>
                <FieldLabel htmlFor="card-holder">Cardholder Name</FieldLabel>
                <TextInput
                  id="card-holder"
                  placeholder="Aarav Sharma"
                  value={cardholder}
                  onChange={(e) => setCardholder(e.target.value)}
                />
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between">
                <FieldLabel htmlFor="card-number">Card Number (PAN)</FieldLabel>
                {number.trim().length >= 13 && (
                  <span className="text-[11px] flex items-center gap-1">
                    {luhnOk ? (
                      <span className="text-[var(--accent-primary)] flex items-center gap-1">
                        <CheckCircle size={12} /> Luhn Valid
                      </span>
                    ) : (
                      <span className="text-amber-400">Failed Luhn check</span>
                    )}
                  </span>
                )}
              </div>
              <TextInput
                id="card-number"
                className="font-secret"
                placeholder="4111 1111 1111 1111"
                value={number}
                onChange={(e) => setNumber(e.target.value)}
              />
              <label className="mt-2 inline-flex items-center gap-2 text-[12px] text-[var(--text-secondary)] cursor-pointer">
                <input
                  type="checkbox"
                  checked={skipLuhn}
                  onChange={(e) => setSkipLuhn(e.target.checked)}
                  className="accent-emerald-500"
                />
                Allow non-standard card number (bypass Luhn check for store/gift cards)
              </label>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              <div>
                <FieldLabel htmlFor="card-expm">Exp Month</FieldLabel>
                <TextInput
                  id="card-expm"
                  placeholder="08"
                  value={expMonth}
                  onChange={(e) => setExpMonth(e.target.value)}
                />
              </div>
              <div>
                <FieldLabel htmlFor="card-expy">Exp Year</FieldLabel>
                <TextInput
                  id="card-expy"
                  placeholder="2028"
                  value={expYear}
                  onChange={(e) => setExpYear(e.target.value)}
                />
              </div>
              <div>
                <FieldLabel htmlFor="card-cvv">CVV / CVC</FieldLabel>
                <TextInput
                  id="card-cvv"
                  type="password"
                  placeholder="3-4 digits"
                  value={cvv}
                  onChange={(e) => setCvv(e.target.value)}
                />
              </div>
              <div>
                <FieldLabel htmlFor="card-pin">ATM / Card PIN</FieldLabel>
                <TextInput
                  id="card-pin"
                  type="password"
                  placeholder="Optional 4-12 digits"
                  value={pin}
                  onChange={(e) => setPin(e.target.value)}
                />
              </div>
            </div>

            <div>
              <FieldLabel htmlFor="card-notes">Billing Address / Notes</FieldLabel>
              <TextArea
                id="card-notes"
                rows={3}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Billing ZIP, customer care, or statement notes…"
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
                  disabled={saving || !title.trim() || !number.trim()}
                >
                  {saving ? "Saving…" : "Save Encrypted Card"}
                </Button>
              )}
            </div>
          </div>
        ) : !detail ? (
          <div className="h-full flex flex-col">
            {err && (
              <div className="mx-7 mt-6 rounded-[8px] border border-red-500/25 bg-red-500/10 px-3.5 py-2.5 text-[12px] text-[var(--danger)] break-words">
                {err}
              </div>
            )}
            <div className="flex-1 min-h-0">
              <EmptyState
                icon={<CreditCard size={24} weight="duotone" />}
                title="Select or add a payment card"
                description="Store debit, credit, or corporate cards with Luhn verification, masked CVV/PIN reveal, and Win+V-safe clipboard copy."
                action={
                  <Button variant="primary" onClick={startNew}>
                    <Plus size={14} weight="bold" />
                    Add Payment Card
                  </Button>
                }
              />
            </div>
          </div>
        ) : (
          <div className="w-full px-7 py-6 space-y-5">
            {err && (
              <div className="rounded-[8px] border border-red-500/25 bg-red-500/10 px-3.5 py-2.5 text-[12px] text-[var(--danger)] break-words">
                {err}
              </div>
            )}
            {msg && (
              <div className="rounded-[8px] border border-emerald-500/25 bg-emerald-500/10 px-3.5 py-2.5 text-[12px] text-[var(--accent-primary)] break-words">
                {msg}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-hairline)] pb-4">
              <div>
                <h2 className="text-[20px] font-semibold text-[var(--text-primary)]">
                  {detail.title}
                </h2>
                <p className="text-[12.5px] text-[var(--text-secondary)]">
                  {detail.brand} · Updated {detail.updated_at}
                </p>
              </div>
              <div className="flex gap-2">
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

            {/* Clean Obsidian Card Preview Surface */}
            <div className="rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-5 space-y-4">
              <div className="flex items-center justify-between">
                <Badge tone="emerald">{detail.brand}</Badge>
                <span className="text-[12px] text-[var(--text-secondary)] font-secret">
                  Exp {detail.exp_month}/{detail.exp_year}
                </span>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="font-secret text-[20px] tracking-wider text-[var(--text-primary)] selectable">
                  {showPan ? formatGroupedPan(detail.number) : `•••• •••• •••• ${detail.last4}`}
                </div>
                <div className="flex items-center gap-1.5">
                  <Button size="sm" variant="ghost" onClick={() => setShowPan((v) => !v)}>
                    {showPan ? <EyeSlash size={14} /> : <Eye size={14} />}
                    {showPan ? "Hide" : "Reveal"}
                  </Button>
                  <Button size="sm" variant="primary" onClick={() => handleCopy("number")}>
                    <Copy size={14} />
                    Copy Number
                  </Button>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-3 border-t border-[var(--border-hairline)] text-[12.5px]">
                <div>
                  <div className="text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
                    Cardholder
                  </div>
                  <div className="mt-0.5 text-[var(--text-primary)] font-medium">
                    {detail.cardholder || "—"}
                  </div>
                </div>

                <div>
                  <div className="text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
                    CVV / CVC
                  </div>
                  <div className="mt-0.5 flex items-center gap-2">
                    <span className="font-secret text-[var(--text-primary)]">
                      {detail.cvv ? (showCvv ? detail.cvv : "•••") : "—"}
                    </span>
                    {detail.cvv && (
                      <>
                        <button
                          type="button"
                          onClick={() => setShowCvv((v) => !v)}
                          className="text-[11px] text-[var(--accent-primary)] hover:underline cursor-pointer"
                        >
                          {showCvv ? "Hide" : "Show"}
                        </button>
                        <Button size="sm" variant="secondary" onClick={() => handleCopy("cvv")}>
                          Copy CVV
                        </Button>
                      </>
                    )}
                  </div>
                </div>

                <div>
                  <div className="text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
                    ATM / Card PIN
                  </div>
                  <div className="mt-0.5 flex items-center gap-2">
                    <span className="font-secret text-[var(--text-primary)]">
                      {detail.pin ? (showPin ? detail.pin : "••••") : "—"}
                    </span>
                    {detail.pin && (
                      <>
                        <button
                          type="button"
                          onClick={() => setShowPin((v) => !v)}
                          className="text-[11px] text-[var(--accent-primary)] hover:underline cursor-pointer"
                        >
                          {showPin ? "Hide" : "Show"}
                        </button>
                        <Button size="sm" variant="secondary" onClick={() => handleCopy("pin")}>
                          Copy PIN
                        </Button>
                      </>
                    )}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap gap-2 pt-2 border-t border-[var(--border-hairline)]">
                <Button size="sm" variant="secondary" onClick={() => handleCopy("expiry")}>
                  <Copy size={13} />
                  Copy Expiry ({detail.exp_month}/{detail.exp_year})
                </Button>
                {detail.cardholder && (
                  <Button size="sm" variant="secondary" onClick={() => handleCopy("cardholder")}>
                    <Copy size={13} />
                    Copy Cardholder
                  </Button>
                )}
              </div>
            </div>

            {detail.notes && (
              <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-4">
                <div className="text-[11px] uppercase tracking-wider text-[var(--text-muted)] mb-1">
                  Notes
                </div>
                <div className="text-[13px] text-[var(--text-primary)] whitespace-pre-wrap selectable">
                  {detail.notes}
                </div>
              </div>
            )}

            <CustomFieldsPanel parentKind="card" parentId={detail.id} />
          </div>
        )}
      </div>
    </div>
  );
};
