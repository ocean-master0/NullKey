import React, { useEffect, useRef, useState } from "react";
import {
  Copy,
  CreditCard,
  IdentificationCard,
  Key,
  Keyboard,
  Lock,
  MagnifyingGlass,
  ShieldCheck,
  Tag,
  X,
} from "@phosphor-icons/react";
import { Badge, Button, TextInput } from "../../components/UiPrimitives";
import {
  KeystrokeCadenceTracker,
  startBehavioralCollector,
  type BehavioralCollectorHandle,
} from "../../lib/behavioralCollector";
import {
  callIpc,
  parseIpcError,
  subscribeEvent,
  type LauncherContextView,
  type LauncherSearchItem,
} from "../../lib/ipc";

export const QuickLauncher: React.FC = () => {
  const [ctx, setCtx] = useState<LauncherContextView | null>(null);
  const [query, setQuery] = useState("");
  const [items, setItems] = useState<LauncherSearchItem[]>([]);
  const [selectedIdx, setSelectedIdx] = useState(0);

  const [masterPwd, setMasterPwd] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const searchRef = useRef<HTMLInputElement | null>(null);
  const pwdRef = useRef<HTMLInputElement | null>(null);
  const isOpenRef = useRef(true);
  const cadenceRef = useRef(new KeystrokeCadenceTracker());
  const collectorRef = useRef<BehavioralCollectorHandle | null>(null);

  const clearEphemeral = () => {
    setQuery("");
    setItems([]);
    setSelectedIdx(0);
    setMasterPwd("");
    setTotpCode("");
    setErr(null);
    setNotice(null);
    cadenceRef.current.reset();
  };

  const refreshContext = async () => {
    try {
      const nextCtx = await callIpc<LauncherContextView>("launcher_get_context");
      setCtx(nextCtx);
      if (!nextCtx.locked) {
        const list = await callIpc<LauncherSearchItem[]>("launcher_search", { query: "" });
        setItems(list);
        setSelectedIdx(0);
        setTimeout(() => searchRef.current?.focus(), 20);
      } else {
        setItems([]);
        setTimeout(() => pwdRef.current?.focus(), 20);
      }
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  useEffect(() => {
    refreshContext();

    let active = true;
    const unsubs: Array<() => void> = [];
    const register = (p: Promise<() => void>) => {
      p.then((u) => {
        if (active) unsubs.push(u);
        else u();
      }).catch(() => {});
    };

    register(
      subscribeEvent("launcher-opened", () => {
        isOpenRef.current = true;
        clearEphemeral();
        refreshContext();
      }),
    );
    register(
      subscribeEvent("launcher-clear", () => {
        isOpenRef.current = false;
        clearEphemeral();
      }),
    );
    register(
      subscribeEvent("vault-locked", () => {
        clearEphemeral();
        if (isOpenRef.current) refreshContext();
      }),
    );

    return () => {
      active = false;
      for (const u of unsubs) u();
    };
  }, []);

  useEffect(() => {
    if (!isOpenRef.current || !ctx || ctx.locked) return;
    collectorRef.current = startBehavioralCollector({
      paused: () => !isOpenRef.current || !ctx || ctx.locked,
    });
    return () => {
      collectorRef.current?.stop();
      collectorRef.current = null;
    };
  }, [ctx?.locked]);

  useEffect(() => {
    if (!isOpenRef.current || !ctx || ctx.locked) return;
    let cancelled = false;
    callIpc<LauncherSearchItem[]>("launcher_search", { query })
      .then((list) => {
        if (!cancelled) {
          setItems(list);
          setSelectedIdx(0);
        }
      })
      .catch((e2) => {
        if (!cancelled) setErr(parseIpcError(e2).message);
      });
    return () => {
      cancelled = true;
    };
  }, [query, ctx?.locked]);

  const hideLauncher = async () => {
    isOpenRef.current = false;
    clearEphemeral();
    await callIpc("launcher_hide").catch(() => {});
  };

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setErr(null);
    try {
      if (ctx?.twofa_required) {
        await callIpc("auth_verify_totp", { code: totpCode.trim() });
        setTotpCode("");
      } else {
        const unlockCadence = cadenceRef.current.summarizeAndReset();
        await callIpc("auth_unlock", {
          masterPassword: masterPwd,
          unlockCadence,
        });
        setMasterPwd("");
      }
      await refreshContext();
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    } finally {
      setBusy(false);
    }
  };

  const triggerAutoType = async (item: LauncherSearchItem) => {
    if (busy) return;
    collectorRef.current?.flushNow();
    setBusy(true);
    setErr(null);
    try {
      await callIpc<boolean>("launcher_auto_type", {
        kind: item.kind,
        id: item.id,
        pattern: null,
      });
      clearEphemeral();
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    } finally {
      setBusy(false);
    }
  };

  const triggerCopy = async (
    item: LauncherSearchItem,
    field: "secret" | "username" | "totp",
    hideAfter = true,
  ) => {
    if (busy) return;
    collectorRef.current?.flushNow();
    setBusy(true);
    setErr(null);
    try {
      const apiField =
        item.kind === "password"
          ? field === "secret"
            ? "password"
            : field
          : item.kind === "card"
            ? field === "totp"
              ? "pin"
              : field === "username"
                ? "cardholder"
                : "number"
            : field;
      await callIpc("launcher_copy_field", {
        kind: item.kind,
        id: item.id,
        field: apiField,
        customParentKind: item.custom_parent_kind,
        customParentId: item.custom_parent_id,
        customLabel: item.custom_label,
        hideAfter,
      });
      if (!hideAfter) {
        setNotice(`Copied ${field} (30s auto-wipe active)`);
      } else {
        clearEphemeral();
      }
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    } finally {
      setBusy(false);
    }
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      e.preventDefault();
      hideLauncher();
      return;
    }
    if (!ctx || ctx.locked || items.length === 0) return;
    const current = items[selectedIdx];
    if (!current) return;

    if (e.key === "ArrowDown") {
      e.preventDefault();
      setSelectedIdx((i) => Math.min(items.length - 1, i + 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setSelectedIdx((i) => Math.max(0, i - 1));
    } else if (e.key === "Enter") {
      e.preventDefault();
      if (ctx.autotype_enabled && current.can_autotype && ctx.has_target) {
        triggerAutoType(current);
      } else {
        triggerCopy(current, "secret", true);
      }
    } else if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === "c") {
      e.preventDefault();
      triggerCopy(current, "username", true);
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "c") {
      e.preventDefault();
      triggerCopy(current, "secret", true);
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "t") {
      e.preventDefault();
      if (current.has_totp) triggerCopy(current, "totp", true);
    }
  };

  const kindIcon = (kind: LauncherSearchItem["kind"]) => {
    switch (kind) {
      case "card":
        return <CreditCard size={15} className="text-sky-400 shrink-0" />;
      case "identity":
        return <IdentificationCard size={15} className="text-amber-400 shrink-0" />;
      case "custom":
        return <Tag size={15} className="text-violet-400 shrink-0" />;
      default:
        return <Key size={15} className="text-[var(--accent-primary)] shrink-0" />;
    }
  };

  return (
    <div
      onKeyDown={onKeyDown}
      className="h-screen w-screen flex flex-col bg-[var(--bg-canvas)] border border-[var(--border-hairline)] overflow-hidden select-none"
    >
      {/* Top Bar */}
      <div className="px-4 py-2.5 border-b border-[var(--border-hairline)] bg-[var(--bg-sidebar)] flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <Badge tone="emerald">NullKey Launcher</Badge>
          {ctx?.has_target && ctx.target_title && (
            <span className="text-[11.5px] text-[var(--text-secondary)] truncate">
              Target: <strong className="text-[var(--text-primary)]">{ctx.target_title}</strong>
              {ctx.target_process ? ` (${ctx.target_process})` : ""}
            </span>
          )}
        </div>
        <button
          type="button"
          onClick={hideLauncher}
          className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
          aria-label="Close quick launcher"
        >
          <X size={15} />
        </button>
      </div>

      {err && (
        <div className="mx-4 mt-2.5 rounded-[6px] border border-red-500/30 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)] break-words">
          {err}
        </div>
      )}
      {notice && (
        <div className="mx-4 mt-2.5 rounded-[6px] border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-[12px] text-[var(--accent-primary)]">
          {notice}
        </div>
      )}

      {!ctx || ctx.locked ? (
        <form onSubmit={handleUnlock} className="flex-1 flex flex-col justify-center px-8 space-y-4">
          <div className="flex items-center gap-2.5">
            <Lock size={20} className="text-[var(--accent-primary)]" />
            <div>
              <h2 className="text-[15px] font-semibold text-[var(--text-primary)]">
                {ctx?.twofa_required
                  ? "Enter 2FA Authenticator Code"
                  : "Unlock NullKey for Quick-Fill"}
              </h2>
              <p className="text-[12px] text-[var(--text-secondary)]">
                Vault unlocks into PQC RAM; Ctrl+Shift+Space closes cleanly with Esc.
              </p>
            </div>
          </div>
          {ctx?.twofa_required ? (
            <TextInput
              ref={pwdRef}
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
              placeholder="6-digit 2FA or recovery code"
              autoFocus
            />
          ) : (
            <TextInput
              ref={pwdRef}
              type="password"
              value={masterPwd}
              onChange={(e) => setMasterPwd(e.target.value)}
              onKeyDown={(e) => {
                if (!e.repeat) cadenceRef.current.recordKeyDown();
              }}
              onKeyUp={() => cadenceRef.current.recordKeyUp()}
              placeholder="Master Password"
              autoFocus
            />
          )}
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={hideLauncher}>
              Cancel (Esc)
            </Button>
            <Button
              type="submit"
              variant="primary"
              disabled={
                busy ||
                !ctx ||
                (ctx.twofa_required ? totpCode.trim().length !== 6 : !masterPwd)
              }
            >
              {busy ? "Verifying…" : ctx?.twofa_required ? "Verify Code" : "Unlock Vault"}
            </Button>
          </div>
        </form>
      ) : (
        <>
          <div className="px-4 py-2.5 border-b border-[var(--border-hairline)] relative">
            <MagnifyingGlass
              size={15}
              className="absolute left-7 top-1/2 -translate-y-1/2 text-[var(--text-muted)]"
            />
            <TextInput
              ref={searchRef}
              className="pl-9"
              placeholder="Search logins, cards, identities, custom fields…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              autoFocus
            />
          </div>

          <div className="flex-1 overflow-y-auto px-3 py-2 space-y-1">
            {items.length === 0 ? (
              <div className="py-10 text-center text-[12.5px] text-[var(--text-muted)]">
                No matching vault entries found.
              </div>
            ) : (
              items.map((item, idx) => {
                const selected = idx === selectedIdx;
                return (
                  <div
                    key={`${item.kind}-${item.id}`}
                    onClick={() => setSelectedIdx(idx)}
                    className={`rounded-[7px] px-3 py-2 flex items-center justify-between gap-3 border cursor-pointer transition-colors ${
                      selected
                        ? "bg-[var(--bg-selected)] border-emerald-500/35"
                        : "bg-[var(--bg-surface)] border-transparent hover:bg-[var(--bg-hover)]"
                    }`}
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      {kindIcon(item.kind)}
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="text-[13.5px] font-medium text-[var(--text-primary)] truncate">
                            {item.title}
                          </span>
                          {item.has_totp && (
                            <Badge tone="emerald">
                              <ShieldCheck size={11} />
                              2FA
                            </Badge>
                          )}
                        </div>
                        <div className="text-[11.5px] text-[var(--text-secondary)] truncate">
                          {item.subtitle || item.kind}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-1 shrink-0">
                      {ctx.autotype_enabled && item.can_autotype && ctx.has_target && (
                        <Button
                          size="sm"
                          variant="primary"
                          disabled={busy}
                          onClick={(ev) => {
                            ev.stopPropagation();
                            triggerAutoType(item);
                          }}
                        >
                          <Keyboard size={13} />
                          Auto-Type
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={busy}
                        onClick={(ev) => {
                          ev.stopPropagation();
                          triggerCopy(item, "secret", true);
                        }}
                      >
                        <Copy size={13} />
                        Copy
                      </Button>
                    </div>
                  </div>
                );
              })
            )}
          </div>

          <div className="px-4 py-2 border-t border-[var(--border-hairline)] bg-[var(--bg-sidebar)] flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--text-muted)]">
            <span>
              <strong className="text-[var(--text-secondary)]">Enter</strong>{" "}
              {ctx.autotype_enabled && ctx.has_target ? "Auto-Type" : "Copy Secret"} ·{" "}
              <strong className="text-[var(--text-secondary)]">Ctrl+C</strong> Copy ·{" "}
              <strong className="text-[var(--text-secondary)]">Ctrl+Shift+C</strong> User ·{" "}
              <strong className="text-[var(--text-secondary)]">Ctrl+T</strong> OTP
            </span>
            <span>Esc closes</span>
          </div>
        </>
      )}
    </div>
  );
};
