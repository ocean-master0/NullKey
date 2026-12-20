import React, { useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import {
  ArrowCounterClockwise,
  CaretDown,
  CaretRight,
  ClockCounterClockwise,
  Copy,
  Eye,
  EyeSlash,
  Key,
  MagnifyingGlass,
  PencilSimple,
  Plus,
  ShieldCheck,
  ShieldWarning,
  SlidersHorizontal,
  Trash,
  Wrench,
  CheckCircle,
} from "@phosphor-icons/react";
import {
  Badge,
  Button,
  EmptyState,
  FieldLabel,
  Modal,
  SiteMonogram,
  TextArea,
  TextInput,
} from "../../components/UiPrimitives";
import { SecretText } from "../../components/SecretText";
import { CustomFieldsPanel } from "../../components/CustomFieldsPanel";
import {
  callIpc,
  parseIpcError,
  type BreachResult,
  type DecryptedPasswordView,
  type DomainRiskReport,
  type GeneratedPasswordView,
  type LiveTotpCodeView,
  type PasswordHistoryMetaView,
  type PasswordInfoView,
  type PasswordSummary,
} from "../../lib/ipc";

interface PasswordsWorkspaceProps {
  selectedId: number | null;
  onSelectId: (id: number | null) => void;
  prefillPassword?: string | null;
  onConsumePrefill?: () => void;
  focusTrigger: number;
  startNewTrigger: number;
  searchInputRef: React.RefObject<HTMLInputElement | null>;
}

type FilterMode = "all" | "quarantined";

export const PasswordsWorkspace: React.FC<PasswordsWorkspaceProps> = ({
  selectedId,
  onSelectId,
  prefillPassword,
  onConsumePrefill,
  focusTrigger,
  startNewTrigger,
  searchInputRef,
}) => {
  const [items, setItems] = useState<PasswordSummary[]>([]);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<FilterMode>("all");
  const [loading, setLoading] = useState(true);

  const [detail, setDetail] = useState<PasswordInfoView | null>(null);
  const [revealedSecret, setRevealedSecret] = useState<string | null>(null);
  const [revealBusy, setRevealBusy] = useState(false);
  const [revealed, setRevealed] = useState(false);
  const [liveOtp, setLiveOtp] = useState<LiveTotpCodeView | null>(null);
  const [historyMeta, setHistoryMeta] = useState<PasswordHistoryMetaView[]>([]);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [historyRevealed, setHistoryRevealed] = useState<Record<number, string>>({});
  const [breach, setBreach] = useState<BreachResult | null>(null);
  const [checkingBreach, setCheckingBreach] = useState(false);

  const [editing, setEditing] = useState(false);
  const [editingId, setEditingId] = useState<number | null>(null);
  const [formSite, setFormSite] = useState("");
  const [formUser, setFormUser] = useState("");
  const [formPwd, setFormPwd] = useState("");
  const [formPwdVisible, setFormPwdVisible] = useState(false);
  const [saving, setSaving] = useState(false);
  const savingRef = useRef(false);
  const [formNotes, setFormNotes] = useState("");
  const [formTotp, setFormTotp] = useState("");
  const [showTotpInput, setShowTotpInput] = useState(false);
  const [editingHasTotp, setEditingHasTotp] = useState(false);
  const [removeExistingTotp, setRemoveExistingTotp] = useState(false);
  const [overwriteConfirm, setOverwriteConfirm] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [domainRisk, setDomainRisk] = useState<DomainRiskReport | null>(null);

  useEffect(() => {
    if (!editing || !formSite.trim()) {
      setDomainRisk(null);
      return;
    }
    const timer = setTimeout(() => {
      callIpc<DomainRiskReport>("phishing_check_url", {
        input: formSite.trim(),
        includeAi: false,
      })
        .then(setDomainRisk)
        .catch(() => setDomainRisk(null));
    }, 150);
    return () => clearTimeout(timer);
  }, [editing, formSite]);

  // Inline generator popover inside editor
  const [genOpen, setGenOpen] = useState(false);
  const [genLen, setGenLen] = useState(20);
  const [genUpper, setGenUpper] = useState(true);
  const [genLower, setGenLower] = useState(true);
  const [genDigits, setGenDigits] = useState(true);
  const [genSpecial, setGenSpecial] = useState(true);

  // Repair quarantined entry modal
  const [repairOpen, setRepairOpen] = useState(false);
  const [repairPwd, setRepairPwd] = useState("");
  const [repairError, setRepairError] = useState<string | null>(null);
  const [detailRefreshSeq, setDetailRefreshSeq] = useState(0);
  const [feedback, setFeedback] = useState<string | null>(null);

  const listParentRef = useRef<HTMLDivElement | null>(null);

  const loadList = async (q?: string) => {
    setLoading(true);
    try {
      const list = await callIpc<PasswordSummary[]>("passwords_list", {
        query: q ?? query,
      });
      setItems(list);
      if (list.length > 0 && selectedId === null && !editing) {
        onSelectId(list[0].id);
      }
    } catch (err) {
      setFeedback(parseIpcError(err).message);
    } finally {
      setLoading(false);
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
    if (prefillPassword) {
      startNewEntry(prefillPassword);
      onConsumePrefill?.();
    }
  }, [prefillPassword]);

  useEffect(() => {
    if (startNewTrigger > 0) {
      startNewEntry();
    }
  }, [startNewTrigger]);

  const selectedSummary = useMemo(
    () => (selectedId === null ? undefined : items.find((i) => i.id === selectedId)),
    [items, selectedId],
  );

  useEffect(() => {
    let cancelled = false;
    setRevealed(false);
    setRevealedSecret(null);
    setBreach(null);
    setFormError(null);
    setOverwriteConfirm(false);
    setHistoryMeta([]);
    setHistoryOpen(false);
    setHistoryRevealed({});
    setLiveOtp(null);
    setDetail(null);
    if (selectedId === null) {
      return;
    }
    if (selectedSummary?.quarantined) {
      setDetail({
        id: selectedSummary.id,
        website: selectedSummary.website,
        username: selectedSummary.username,
        notes: "",
        has_totp: false,
        quarantined: true,
        password_updated_at: selectedSummary.password_updated_at,
        updated_at: selectedSummary.updated_at,
      });
      return;
    }
    if (loading && !selectedSummary) {
      return;
    }
    // Load metadata only so plaintext passwords never enter the WebView2 JS heap unless revealed.
    callIpc<PasswordInfoView>("passwords_get_info", { id: selectedId })
      .then((d) => {
        if (cancelled) return;
        setDetail(d);
        callIpc<PasswordHistoryMetaView[]>("passwords_list_history", { id: d.id })
          .then((hist) => {
            if (!cancelled) setHistoryMeta(hist);
          })
          .catch(() => {
            if (!cancelled) setHistoryMeta([]);
          });
      })
      .catch((err) => {
        if (!cancelled) setFeedback(parseIpcError(err).message);
      });
    return () => {
      cancelled = true;
      setRevealedSecret(null);
    };
  }, [selectedId, selectedSummary?.id, selectedSummary?.quarantined, loading, focusTrigger, detailRefreshSeq]);

  useEffect(() => {
    if (!detail || !detail.has_totp || editing) {
      setLiveOtp(null);
      return;
    }
    let active = true;
    const fetchOtp = () => {
      callIpc<LiveTotpCodeView | null>("passwords_get_live_otp", { id: detail.id })
        .then((res) => {
          if (active) setLiveOtp(res);
        })
        .catch(() => {});
    };
    fetchOtp();
    const timer = window.setInterval(fetchOtp, 1000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [detail?.id, detail?.has_totp, editing]);

  const filteredItems = useMemo(() => {
    if (filter === "quarantined") return items.filter((i) => i.quarantined);
    return items;
  }, [items, filter]);

  const virtualizer = useVirtualizer({
    count: filteredItems.length,
    getScrollElement: () => listParentRef.current,
    estimateSize: () => 60,
    overscan: 8,
  });

  const startNewEntry = (initialPassword = "") => {
    setEditing(true);
    setEditingId(null);
    setFormSite("");
    setFormUser("");
    setFormPwd(initialPassword);
    setFormPwdVisible(false);
    setFormNotes("");
    setFormTotp("");
    setShowTotpInput(false);
    setEditingHasTotp(false);
    setRemoveExistingTotp(false);
    setFormError(null);
    setOverwriteConfirm(false);
    setGenOpen(false);
  };

  const handleToggleReveal = async () => {
    if (!detail) return;
    if (revealed) {
      setRevealed(false);
      setRevealedSecret(null);
      return;
    }
    setRevealBusy(true);
    try {
      const full = await callIpc<DecryptedPasswordView>("passwords_reveal", { id: detail.id });
      setRevealedSecret(full.password);
      setRevealed(true);
    } catch (err) {
      setFeedback(parseIpcError(err).message);
    } finally {
      setRevealBusy(false);
    }
  };

  const startEditCurrent = async () => {
    if (!detail) return;
    let secret = revealedSecret;
    if (secret === null) {
      setRevealBusy(true);
      try {
        const full = await callIpc<DecryptedPasswordView>("passwords_reveal", { id: detail.id });
        secret = full.password;
      } catch (err) {
        setFeedback(parseIpcError(err).message);
        return;
      } finally {
        setRevealBusy(false);
      }
    }
    setEditing(true);
    setEditingId(detail.id);
    setFormSite(detail.website);
    setFormUser(detail.username);
    setFormPwd(secret);
    setFormPwdVisible(false);
    setFormNotes(detail.notes);
    setFormTotp("");
    setShowTotpInput(false);
    setEditingHasTotp(detail.has_totp);
    setRemoveExistingTotp(false);
    setFormError(null);
    setOverwriteConfirm(false);
    setGenOpen(false);
  };

  const cancelEditing = () => {
    setEditing(false);
    setEditingId(null);
    setFormPwd("");
    setFormPwdVisible(false);
    setFormTotp("");
    setShowTotpInput(false);
    setFormError(null);
    setOverwriteConfirm(false);
    setGenOpen(false);
  };

  const handleSave = async (forceOverwrite = overwriteConfirm) => {
    if (savingRef.current) return;
    savingRef.current = true;
    setSaving(true);
    setFormError(null);
    try {
      const id = await callIpc<number>("passwords_save", {
        id: editingId,
        website: formSite,
        username: formUser,
        password: formPwd,
        notes: formNotes,
        overwrite: forceOverwrite,
      });
      // Immediately bind editingId to saved record so a failed TOTP step never re-inserts (`BUG-063`).
      setEditingId(id);
      if (removeExistingTotp) {
        await callIpc("passwords_set_totp", { id, secretOrUri: null });
      } else if (formTotp.trim()) {
        await callIpc("passwords_set_totp", { id, secretOrUri: formTotp.trim() });
      }
      setEditing(false);
      setEditingId(null);
      setFormPwd("");
      setFormPwdVisible(false);
      setFormTotp("");
      setShowTotpInput(false);
      setRemoveExistingTotp(false);
      setOverwriteConfirm(false);
      await loadList();
      onSelectId(id);
      setDetailRefreshSeq((n) => n + 1);
    } catch (err) {
      const parsed = parseIpcError(err);
      if (parsed.code === "DUPLICATE_ENTRY") {
        setOverwriteConfirm(true);
        setFormError("An entry for this website already exists. Click 'Confirm Overwrite' to update it.");
      } else {
        setFormError(parsed.message);
      }
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!detail) return;
    try {
      await callIpc("passwords_delete", { id: detail.id });
      setEditing(false);
      onSelectId(null);
      await loadList();
    } catch (err) {
      setFeedback(parseIpcError(err).message);
    }
  };

  const handleInlineGenerate = async () => {
    try {
      const res = await callIpc<GeneratedPasswordView>("generator_generate", {
        length: genLen,
        includeUpper: genUpper,
        includeLower: genLower,
        includeDigits: genDigits,
        includeSpecial: genSpecial,
      });
      setFormPwd(res.password);
    } catch (err) {
      setFormError(parseIpcError(err).message);
    }
  };

  const handleBreachCheck = async () => {
    if (!detail) return;
    setCheckingBreach(true);
    try {
      const res = await callIpc<BreachResult>("passwords_check_breach", { id: detail.id });
      setBreach(res);
    } catch (err) {
      setFeedback(parseIpcError(err).message);
    } finally {
      setCheckingBreach(false);
    }
  };

  const handleRepairSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail) return;
    setRepairError(null);
    try {
      await callIpc("passwords_repair", { id: detail.id, newPassword: repairPwd });
      setRepairOpen(false);
      setRepairPwd("");
      await loadList();
      onSelectId(detail.id);
      setDetailRefreshSeq((n) => n + 1);
    } catch (err) {
      setRepairError(parseIpcError(err).message);
    }
  };

  const quarantinedCount = items.filter((i) => i.quarantined).length;

  return (
    <div className="flex h-full min-h-0">
      {/* Pane 2: Master Feed */}
      <div className="w-[340px] shrink-0 border-r border-[var(--border-hairline)] bg-[var(--bg-surface)] flex flex-col min-h-0">
        <div className="p-3.5 border-b border-[var(--border-hairline)] space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-[14.5px] font-semibold text-[var(--text-primary)]">
              Logins <span className="text-[var(--text-muted)] font-normal">({items.length})</span>
            </h2>
            <Button size="sm" variant="primary" onClick={() => startNewEntry()}>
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
              ref={searchInputRef}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search logins… (/)"
              className="pl-8 py-1.5 text-[12px]"
            />
          </div>
          {quarantinedCount > 0 && (
            <div className="flex gap-1.5">
              <button
                type="button"
                onClick={() => setFilter("all")}
                className={`px-2 py-0.5 text-[11px] rounded-[6px] border cursor-pointer ${
                  filter === "all"
                    ? "bg-[var(--bg-selected)] border-emerald-500/30 text-[var(--accent-primary)]"
                    : "border-[var(--border-hairline)] text-[var(--text-secondary)]"
                }`}
              >
                All ({items.length})
              </button>
              <button
                type="button"
                onClick={() => setFilter("quarantined")}
                className={`px-2 py-0.5 text-[11px] rounded-[6px] border cursor-pointer ${
                  filter === "quarantined"
                    ? "bg-amber-500/15 border-amber-500/35 text-amber-400"
                    : "border-[var(--border-hairline)] text-[var(--text-secondary)]"
                }`}
              >
                Needs Repair ({quarantinedCount})
              </button>
            </div>
          )}
        </div>

        <div ref={listParentRef} className="flex-1 overflow-y-auto p-1.5">
          {loading && items.length === 0 ? (
            <div className="p-4 text-[12px] text-[var(--text-muted)]">Decrypting metadata…</div>
          ) : filteredItems.length === 0 ? (
            <div className="p-4 text-center text-[12px] text-[var(--text-muted)]">
              No matching logins found.
            </div>
          ) : (
            <div
              style={{ height: `${virtualizer.getTotalSize()}px`, position: "relative", width: "100%" }}
            >
              {virtualizer.getVirtualItems().map((vRow) => {
                const item = filteredItems[vRow.index];
                const active = selectedId === item.id && !editing;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setEditing(false);
                      onSelectId(item.id);
                    }}
                    style={{
                      position: "absolute",
                      top: 0,
                      left: 0,
                      width: "100%",
                      height: `${vRow.size}px`,
                      transform: `translateY(${vRow.start}px)`,
                    }}
                    className={`w-full flex items-center gap-2.5 px-2.5 py-2 rounded-[8px] text-left transition-colors cursor-pointer ${
                      active
                        ? "bg-[var(--bg-selected)] border border-emerald-500/25"
                        : "hover:bg-[var(--bg-hover)] border border-transparent"
                    }`}
                  >
                    <SiteMonogram label={item.website} />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate text-[14px] font-medium text-[var(--text-primary)]">
                          {item.website}
                        </span>
                        {item.quarantined && (
                          <Badge tone="warning" className="shrink-0">
                            Repair
                          </Badge>
                        )}
                        {item.has_totp && (
                          <Badge tone="emerald" className="shrink-0">
                            2FA
                          </Badge>
                        )}
                      </div>
                      <div className="truncate text-[12px] text-[var(--text-secondary)]">
                        {item.username}
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Pane 3: Detail Inspector */}
      <div className="flex-1 bg-[var(--bg-canvas)] overflow-y-auto min-h-0">
        {feedback && (
          <div className="mx-6 mt-4 rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3 py-2 text-[12px] text-[var(--text-secondary)] flex justify-between">
            <span>{feedback}</span>
            <button onClick={() => setFeedback(null)} className="text-[var(--text-muted)] cursor-pointer">
              Dismiss
            </button>
          </div>
        )}

        {editing ? (
          <div className="w-full px-7 py-6 space-y-5">
            <div className="flex items-center justify-between border-b border-[var(--border-hairline)] pb-4">
              <h2 className="text-[19px] font-semibold text-[var(--text-primary)]">
                {editingId !== null || overwriteConfirm ? "Edit Login" : "New Login"}
              </h2>
              <Button variant="ghost" onClick={cancelEditing}>
                Cancel
              </Button>
            </div>

            {formError && (
              <div className="rounded-[8px] border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-[12px] text-[var(--warning)]">
                {formError}
              </div>
            )}

            <div className="space-y-4">
              <div>
                <FieldLabel htmlFor="pwd-site">Website or Service</FieldLabel>
                <TextInput
                  id="pwd-site"
                  placeholder="github.com"
                  value={formSite}
                  onChange={(e) => {
                    setFormSite(e.target.value);
                    setOverwriteConfirm(false);
                  }}
                />
                {domainRisk &&
                  domainRisk.overall_severity !== "none" &&
                  domainRisk.findings.length > 0 && (
                    <div
                      className={`mt-2 rounded-[6px] border px-3 py-2 text-[11.5px] space-y-1 ${
                        domainRisk.overall_severity === "critical"
                          ? "border-red-500/35 bg-red-500/12 text-[var(--danger)]"
                          : domainRisk.overall_severity === "warning"
                            ? "border-amber-500/35 bg-amber-500/12 text-amber-200"
                            : "border-sky-500/30 bg-sky-500/10 text-[var(--info)]"
                      }`}
                    >
                      {domainRisk.findings.map((f, idx) => (
                        <div key={`${f.code}-${idx}`} className="flex items-start gap-1.5">
                          <ShieldWarning size={14} className="shrink-0 mt-0.5" />
                          <span>{f.message}</span>
                        </div>
                      ))}
                    </div>
                  )}
              </div>
              <div>
                <FieldLabel htmlFor="pwd-user">Username / Email</FieldLabel>
                <TextInput
                  id="pwd-user"
                  placeholder="you@domain.com"
                  value={formUser}
                  onChange={(e) => setFormUser(e.target.value)}
                />
              </div>
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <FieldLabel htmlFor="pwd-secret">Password</FieldLabel>
                  <button
                    type="button"
                    onClick={() => setGenOpen((v) => !v)}
                    className="inline-flex items-center gap-1 text-[11px] text-[var(--accent-primary)] hover:underline cursor-pointer"
                  >
                    <SlidersHorizontal size={13} />
                    {genOpen ? "Hide Generator" : "Inline Generate"}
                  </button>
                </div>
                <div className="relative">
                  <TextInput
                    id="pwd-secret"
                    type={formPwdVisible ? "text" : "password"}
                    className="pr-9 font-secret"
                    placeholder="Enter or generate a strong password"
                    value={formPwd}
                    onChange={(e) => setFormPwd(e.target.value)}
                  />
                  <button
                    type="button"
                    onClick={() => setFormPwdVisible((v) => !v)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                    aria-label="Toggle password visibility"
                  >
                    {formPwdVisible ? <EyeSlash size={16} /> : <Eye size={16} />}
                  </button>
                </div>
                {genOpen && (
                  <div className="mt-2 rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-3 space-y-2.5">
                    <div className="flex items-center justify-between text-[12px]">
                      <span className="text-[var(--text-secondary)]">Length: {genLen}</span>
                      <input
                        type="range"
                        min={12}
                        max={64}
                        value={genLen}
                        onChange={(e) => setGenLen(Number(e.target.value))}
                        className="w-44 accent-[var(--accent-primary)]"
                      />
                    </div>
                    <div className="flex flex-wrap gap-2 text-[11px]">
                      {[
                        ["Uppercase", genUpper, setGenUpper],
                        ["Lowercase", genLower, setGenLower],
                        ["Digits", genDigits, setGenDigits],
                        ["Symbols", genSpecial, setGenSpecial],
                      ].map(([label, val, setter]) => (
                        <button
                          key={label as string}
                          type="button"
                          onClick={() => (setter as React.Dispatch<React.SetStateAction<boolean>>)(!(val as boolean))}
                          className={`px-2 py-1 rounded-[6px] border cursor-pointer ${
                            val
                              ? "bg-[var(--bg-selected)] border-emerald-500/30 text-[var(--accent-primary)]"
                              : "border-[var(--border-hairline)] text-[var(--text-muted)]"
                          }`}
                        >
                          {label as string}
                        </button>
                      ))}
                      <Button size="sm" variant="primary" type="button" onClick={handleInlineGenerate} className="ml-auto">
                        Roll Password
                      </Button>
                    </div>
                  </div>
                )}
              </div>
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <FieldLabel htmlFor="pwd-totp">2FA Authenticator Secret (Optional)</FieldLabel>
                  {editingHasTotp && !removeExistingTotp && (
                    <button
                      type="button"
                      onClick={() => setRemoveExistingTotp(true)}
                      className="text-[11px] text-[var(--danger)] hover:underline cursor-pointer"
                    >
                      Remove 2FA
                    </button>
                  )}
                </div>
                {removeExistingTotp ? (
                  <div className="rounded-[6px] border border-red-500/25 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)] flex items-center justify-between">
                    <span>Existing 2FA authenticator will be removed on Save.</span>
                    <button
                      type="button"
                      onClick={() => setRemoveExistingTotp(false)}
                      className="underline cursor-pointer"
                    >
                      Keep
                    </button>
                  </div>
                ) : (
                  <div className="relative">
                    <TextInput
                      id="pwd-totp"
                      type={showTotpInput ? "text" : "password"}
                      className="pr-9 font-secret"
                      placeholder={
                        editingHasTotp
                          ? "2FA configured — leave blank to keep existing, or paste new Base32/otpauth://"
                          : "Paste Base32 secret (e.g. JBSWY3DP...) or otpauth://totp/..."
                      }
                      value={formTotp}
                      onChange={(e) => setFormTotp(e.target.value)}
                    />
                    <button
                      type="button"
                      onClick={() => setShowTotpInput((v) => !v)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                      aria-label="Toggle TOTP secret visibility"
                    >
                      {showTotpInput ? <EyeSlash size={16} /> : <Eye size={16} />}
                    </button>
                  </div>
                )}
              </div>
              <div>
                <FieldLabel htmlFor="pwd-notes">Notes (Optional)</FieldLabel>
                <TextArea
                  id="pwd-notes"
                  rows={4}
                  placeholder="Security questions, recovery hints, or organization info…"
                  value={formNotes}
                  onChange={(e) => setFormNotes(e.target.value)}
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                {overwriteConfirm && (
                  <Button variant="primary" onClick={() => handleSave(true)} disabled={saving}>
                    {saving ? "Saving…" : "Confirm Overwrite"}
                  </Button>
                )}
                {!overwriteConfirm && (
                  <Button
                    variant="primary"
                    onClick={() => handleSave(false)}
                    disabled={saving || !formSite.trim() || !formUser.trim() || !formPwd}
                  >
                    {saving ? "Saving…" : "Save Entry"}
                  </Button>
                )}
              </div>
            </div>
          </div>
        ) : !detail ? (
          <EmptyState
            icon={<Key size={22} weight="duotone" />}
            title="Select a login to inspect"
            description="Passwords stay encrypted in SQLite and are decrypted on demand under Zeroizing memory."
            action={
              <Button variant="primary" onClick={() => startNewEntry()}>
                <Plus size={14} weight="bold" />
                Add First Login
              </Button>
            }
          />
        ) : detail.quarantined ? (
          <div className="w-full px-7 py-6 space-y-4">
            <div className="flex items-center gap-3">
              <SiteMonogram label={detail.website} size="lg" />
              <div>
                <h2 className="text-[20px] font-semibold text-[var(--text-primary)]">{detail.website}</h2>
                <p className="text-[13px] text-[var(--text-secondary)]">{detail.username}</p>
              </div>
              <Badge tone="warning" className="ml-auto">
                Quarantined V1 Entry
              </Badge>
            </div>
            <div className="rounded-[8px] border border-amber-500/25 bg-amber-500/10 p-4 space-y-3">
              <p className="text-[13px] text-[var(--text-primary)]">
                This entry was preserved safely during V1-to-V2 migration because its original
                ciphertext could not be decoded. Set a fresh password to promote it to Post-Quantum{" "}
                <code className="font-secret">0x03</code> encryption.
              </p>
              <div className="flex gap-2">
                <Button
                  variant="primary"
                  onClick={() => {
                    setRepairError(null);
                    setRepairOpen(true);
                  }}
                >
                  <Wrench size={15} />
                  Repair Password
                </Button>
                <Button variant="danger" onClick={handleDelete}>
                  <Trash size={15} />
                  Delete Entry
                </Button>
              </div>
            </div>
          </div>
        ) : (
          <div className="w-full px-7 py-6 space-y-5">
            {/* Inspector Header */}
            <div className="flex items-center gap-3.5 border-b border-[var(--border-hairline)] pb-4">
              <SiteMonogram label={detail.website} size="lg" />
              <div className="min-w-0 flex-1">
                <h2 className="text-[20px] font-semibold text-[var(--text-primary)] truncate">
                  {detail.website}
                </h2>
                <p className="text-[12.5px] text-[var(--text-secondary)]">
                  Updated {detail.updated_at}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <Button size="sm" variant="secondary" disabled={revealBusy} onClick={() => void startEditCurrent()}>
                  <PencilSimple size={14} />
                  Edit
                </Button>
                <Button size="sm" variant="danger" onClick={handleDelete}>
                  <Trash size={14} />
                  Delete
                </Button>
              </div>
            </div>

            {/* Credential Fields */}
            <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] divide-y divide-[var(--border-hairline)]">
              <div className="flex items-center justify-between gap-4 px-5 py-3.5">
                <div className="min-w-0">
                  <div className="text-[11.5px] uppercase tracking-wider text-[var(--text-muted)]">
                    Username
                  </div>
                  <div className="text-[14.5px] text-[var(--text-primary)] selectable truncate mt-0.5">
                    {detail.username}
                  </div>
                </div>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() =>
                    callIpc("passwords_copy_username", { id: detail.id }).catch((err) =>
                      setFeedback(parseIpcError(err).message),
                    )
                  }
                >
                  <Copy size={15} />
                  Copy
                </Button>
              </div>

              <div className="flex items-center justify-between gap-4 px-5 py-3.5">
                <div className="min-w-0 flex-1">
                  <div className="text-[11.5px] uppercase tracking-wider text-[var(--text-muted)]">
                    Password
                  </div>
                  <div className="mt-1">
                    <SecretText
                      value={revealed && revealedSecret !== null ? revealedSecret : "••••••••••••••"}
                      revealed={revealed && revealedSecret !== null}
                      className="text-[15.5px]"
                    />
                  </div>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={revealBusy}
                    onClick={handleToggleReveal}
                    aria-label="Reveal password"
                  >
                    {revealed ? <EyeSlash size={15} /> : <Eye size={15} />}
                    {revealBusy ? "Loading…" : revealed ? "Hide" : "Reveal"}
                  </Button>
                  <Button
                    size="sm"
                    variant="primary"
                    onClick={() =>
                      callIpc("passwords_copy", { id: detail.id }).catch((err) =>
                        setFeedback(parseIpcError(err).message),
                      )
                    }
                  >
                    <Copy size={14} />
                    Copy Secret
                  </Button>
                </div>
              </div>
            </div>

            {/* Built-In Live Site Authenticator (Doc 16) */}
            {detail.has_totp && liveOtp && (
              <div className="flex items-center justify-between gap-4 rounded-[8px] bg-[var(--bg-surface)] border border-emerald-500/25 px-5 py-3.5">
                <div className="flex items-center gap-3">
                  <div className="w-9 h-9 rounded-[8px] bg-[var(--bg-selected)] flex items-center justify-center shrink-0">
                    <ShieldCheck size={18} className="text-[var(--accent-primary)]" />
                  </div>
                  <div>
                    <div className="text-[11.5px] uppercase tracking-wider text-[var(--text-muted)]">
                      Site 2FA Authenticator ({liveOtp.algorithm})
                    </div>
                    <div className="font-secret text-[20px] font-semibold tracking-wider text-[var(--text-primary)] selectable mt-0.5">
                      {liveOtp.code.length === 6
                        ? `${liveOtp.code.slice(0, 3)} ${liveOtp.code.slice(3)}`
                        : liveOtp.code}
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <div className="flex items-center gap-2 text-[12px] text-[var(--text-secondary)]">
                    <div className="w-16 h-1.5 rounded-full bg-[var(--bg-canvas)] overflow-hidden">
                      <div
                        className="h-full bg-[var(--accent-primary)] transition-all duration-300"
                        style={{
                          width: `${Math.min(
                            100,
                            (liveOtp.remaining_seconds / Math.max(1, liveOtp.period_seconds)) * 100,
                          )}%`,
                        }}
                      />
                    </div>
                    <span className="font-secret w-7 text-right">
                      {liveOtp.remaining_seconds}s
                    </span>
                  </div>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() =>
                      callIpc("passwords_copy_otp", { id: detail.id }).catch((err) =>
                        setFeedback(parseIpcError(err).message),
                      )
                    }
                  >
                    <Copy size={14} />
                    Copy OTP (30s)
                  </Button>
                </div>
              </div>
            )}

            {/* Breach Status Row */}
            <div className="flex items-center justify-between rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] px-4 py-3">
              <div className="flex items-center gap-2.5 text-[12px]">
                {breach === null ? (
                  <>
                    <ShieldWarning size={16} className="text-[var(--text-secondary)]" />
                    <span className="text-[var(--text-secondary)]">
                      HIBP k-Anonymity check (never sends full password)
                    </span>
                  </>
                ) : !breach.reachable ? (
                  <Badge tone="neutral">Offline / HIBP Unreachable</Badge>
                ) : breach.breached ? (
                  <Badge tone="danger">Exposed {breach.count.toLocaleString()} times in breaches</Badge>
                ) : (
                  <Badge tone="emerald">
                    <CheckCircle size={13} />
                    Clean — 0 breaches found {breach.from_cache ? "(cached)" : ""}
                  </Badge>
                )}
              </div>
              <Button size="sm" variant="secondary" disabled={checkingBreach} onClick={handleBreachCheck}>
                {checkingBreach ? "Checking…" : "Check Breach"}
              </Button>
            </div>

            {/* Notes */}
            {detail.notes && (
              <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-4">
                <div className="text-[11px] uppercase tracking-wider text-[var(--text-muted)] mb-1.5">
                  Notes
                </div>
                <div className="text-[13px] text-[var(--text-primary)] whitespace-pre-wrap selectable leading-relaxed">
                  {detail.notes}
                </div>
              </div>
            )}

            <CustomFieldsPanel parentKind="password" parentId={String(detail.id)} />

            {/* Previous Passwords Version History (Doc 21) */}
            {historyMeta.length > 0 && (
              <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] overflow-hidden">
                <button
                  type="button"
                  onClick={() => setHistoryOpen((v) => !v)}
                  className="w-full flex items-center justify-between px-4 py-3 text-left hover:bg-[var(--bg-hover)] cursor-pointer transition-colors"
                >
                  <span className="flex items-center gap-2 text-[12.5px] font-medium text-[var(--text-primary)]">
                    <ClockCounterClockwise size={15} className="text-[var(--accent-primary)]" />
                    Previous Passwords ({historyMeta.length})
                  </span>
                  {historyOpen ? (
                    <CaretDown size={14} className="text-[var(--text-muted)]" />
                  ) : (
                    <CaretRight size={14} className="text-[var(--text-muted)]" />
                  )}
                </button>
                {historyOpen && (
                  <div className="divide-y divide-[var(--border-hairline)] border-t border-[var(--border-hairline)]">
                    {historyMeta.map((h) => {
                      const shown = historyRevealed[h.id];
                      return (
                        <div
                          key={h.id}
                          className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-[12px]"
                        >
                          <div className="min-w-0">
                            <div className="font-secret text-[13px] text-[var(--text-primary)] selectable truncate">
                              {shown !== undefined ? shown : "••••••••••••"}
                            </div>
                            <div className="text-[11px] text-[var(--text-muted)]">
                              Replaced {h.replaced_at}
                            </div>
                          </div>
                          <div className="flex items-center gap-1.5 shrink-0">
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => {
                                if (shown !== undefined) {
                                  setHistoryRevealed((prev) => {
                                    const next = { ...prev };
                                    delete next[h.id];
                                    return next;
                                  });
                                } else {
                                  callIpc<string>("passwords_reveal_history", {
                                    passwordId: detail.id,
                                    historyId: h.id,
                                  })
                                    .then((val) =>
                                      setHistoryRevealed((prev) => ({ ...prev, [h.id]: val })),
                                    )
                                    .catch((err) => setFeedback(parseIpcError(err).message));
                                }
                              }}
                            >
                              {shown !== undefined ? <EyeSlash size={14} /> : <Eye size={14} />}
                              {shown !== undefined ? "Hide" : "Reveal"}
                            </Button>
                            <Button
                              size="sm"
                              variant="secondary"
                              onClick={() =>
                                callIpc("passwords_copy_history", {
                                  passwordId: detail.id,
                                  historyId: h.id,
                                }).catch((err) => setFeedback(parseIpcError(err).message))
                              }
                            >
                              <Copy size={13} />
                              Copy
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={async () => {
                                try {
                                  await callIpc("passwords_restore_history", {
                                    passwordId: detail.id,
                                    historyId: h.id,
                                  });
                                  await loadList();
                                  const refreshed = await callIpc<PasswordInfoView>(
                                    "passwords_get_info",
                                    { id: detail.id },
                                  );
                                  setDetail(refreshed);
                                  setRevealed(false);
                                  setRevealedSecret(null);
                                  const hist = await callIpc<PasswordHistoryMetaView[]>(
                                    "passwords_list_history",
                                    { id: detail.id },
                                  );
                                  setHistoryMeta(hist);
                                  setHistoryRevealed({});
                                  setFeedback("Restored historical password as current.");
                                } catch (err) {
                                  setFeedback(parseIpcError(err).message);
                                }
                              }}
                            >
                              <ArrowCounterClockwise size={13} />
                              Restore
                            </Button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>

      <Modal
        open={repairOpen}
        onClose={() => {
          setRepairOpen(false);
          setRepairError(null);
        }}
        title="Repair Quarantined Entry"
      >
        <form onSubmit={handleRepairSubmit} className="space-y-4">
          <p className="text-[12px] text-[var(--text-secondary)]">
            Enter a working replacement password for <strong>{detail?.website}</strong>:
          </p>
          {repairError && (
            <div className="rounded-[8px] border border-red-500/25 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)] break-words">
              {repairError}
            </div>
          )}
          <TextInput
            className="font-secret"
            value={repairPwd}
            onChange={(e) => setRepairPwd(e.target.value)}
            placeholder="New strong password"
            autoFocus
          />
          <div className="flex justify-end gap-2">
            <Button
              type="button"
              variant="ghost"
              onClick={() => {
                setRepairOpen(false);
                setRepairError(null);
              }}
            >
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={!repairPwd}>
              Repair & Re-Encrypt
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
