import React, { useCallback, useEffect, useState } from "react";
import {
  ArrowsClockwise,
  CheckSquare,
  Clock,
  CloudArrowDown,
  Copy,
  Globe,
  Key,
  LinkSimple,
  ShareNetwork,
  Square,
  StopCircle,
  Trash,
} from "@phosphor-icons/react";
import { Badge, Button, FieldLabel, TextInput } from "../../components/UiPrimitives";
import {
  callIpc,
  parseIpcError,
  type NoteSummary,
  type PasswordSummary,
  type ShareAdminDashboardView,
  type ShareAdminEntryView,
  type ShareLifecycleStatus,
  type ShareLinkInfo,
  type ShareStatusView,
} from "../../lib/ipc";
import {
  computeExpirySeconds,
  formatShareDuration,
  formatUnixShort,
} from "./shareTime";

interface ShareWorkspaceProps {
  shareInfo: ShareLinkInfo | null;
  onShareInfoChange: (info: ShareLinkInfo | null) => void;
}

const EXPIRY_PRESETS: Array<{ label: string; value: number; unit: "minutes" | "hours" }> = [
  { label: "5m", value: 5, unit: "minutes" },
  { label: "15m", value: 15, unit: "minutes" },
  { label: "30m", value: 30, unit: "minutes" },
  { label: "1h", value: 1, unit: "hours" },
  { label: "6h", value: 6, unit: "hours" },
  { label: "24h", value: 24, unit: "hours" },
];

function statusTone(st: ShareLifecycleStatus): "emerald" | "warning" | "danger" | "neutral" {
  switch (st) {
    case "active":
      return "emerald";
    case "otp_expired":
    case "expired":
      return "warning";
    case "otp_locked":
    case "revoked":
      return "danger";
    default:
      return "neutral";
  }
}

function statusLabel(st: ShareLifecycleStatus): string {
  switch (st) {
    case "active":
      return "Active";
    case "otp_expired":
      return "OTP Expired";
    case "otp_locked":
      return "OTP Locked";
    case "consumed":
      return "Viewed / Burned";
    case "expired":
      return "Expired";
    case "revoked":
      return "Revoked";
  }
}

export const ShareWorkspace: React.FC<ShareWorkspaceProps> = ({ shareInfo, onShareInfoChange }) => {
  const [passwords, setPasswords] = useState<PasswordSummary[]>([]);
  const [notes, setNotes] = useState<NoteSummary[]>([]);
  const [selectedPwds, setSelectedPwds] = useState<number[]>([]);
  const [selectedNotes, setSelectedNotes] = useState<number[]>([]);
  const [status, setStatus] = useState<ShareStatusView | null>(null);
  const [dashboard, setDashboard] = useState<ShareAdminDashboardView | null>(null);
  const [panelTab, setPanelTab] = useState<"active" | "history">("active");

  // Creation timer & security options
  const [expiryValue, setExpiryValue] = useState<number>(30);
  const [expiryUnit, setExpiryUnit] = useState<"minutes" | "hours">("minutes");
  const [matchLinkExpiry, setMatchLinkExpiry] = useState(true);
  const [maxViews, setMaxViews] = useState<number>(1);
  const [label, setLabel] = useState("");

  const [busy, setBusy] = useState(false);
  const [rowBusyId, setRowBusyId] = useState<string | null>(null);
  const [installingCf, setInstallingCf] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [tickNowSecs, setTickNowSecs] = useState<number>(() => Math.floor(Date.now() / 1000));
  const [lastSyncSecs, setLastSyncSecs] = useState<number>(() => Math.floor(Date.now() / 1000));

  const refreshAdminDashboard = useCallback(async () => {
    const dash = await callIpc<ShareAdminDashboardView>("share_list").catch(() => null);
    if (dash) {
      setDashboard(dash);
      const nowS = Math.floor(Date.now() / 1000);
      setLastSyncSecs(nowS);
      setTickNowSecs(nowS);
      if (shareInfo && !dash.active.some((a) => a.share_id === shareInfo.share_id)) {
        onShareInfoChange(null);
      }
    }
  }, [onShareInfoChange, shareInfo]);

  const loadAll = useCallback(async () => {
    const [p, n, st, dash] = await Promise.all([
      callIpc<PasswordSummary[]>("passwords_list", { query: null }),
      callIpc<NoteSummary[]>("notes_list", { query: null }),
      callIpc<ShareStatusView>("share_status"),
      callIpc<ShareAdminDashboardView>("share_list").catch(() => null),
    ]);
    setPasswords(p.filter((i) => !i.quarantined));
    setNotes(n.filter((i) => !i.quarantined));
    setStatus(st);
    if (dash) {
      setDashboard(dash);
      const nowS = Math.floor(Date.now() / 1000);
      setLastSyncSecs(nowS);
      setTickNowSecs(nowS);
    }
  }, []);

  useEffect(() => {
    loadAll().catch((err) => setError(parseIpcError(err).message));
  }, [loadAll]);

  // Smooth 1s countdown ticks + 5s server sync for active admin panel
  useEffect(() => {
    const tickTimer = window.setInterval(() => {
      setTickNowSecs(Math.floor(Date.now() / 1000));
    }, 1000);
    const pollTimer = window.setInterval(() => {
      void refreshAdminDashboard();
    }, 5000);
    return () => {
      window.clearInterval(tickTimer);
      window.clearInterval(pollTimer);
    };
  }, [refreshAdminDashboard]);

  const toggleId = (arr: number[], setArr: (v: number[]) => void, id: number) => {
    setArr(arr.includes(id) ? arr.filter((x) => x !== id) : [...arr, id]);
  };

  const handleInstallCf = async () => {
    setError(null);
    setInstallingCf(true);
    try {
      await callIpc("share_install_cloudflared");
      await loadAll();
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      setInstallingCf(false);
    }
  };

  const expirySeconds = computeExpirySeconds(expiryValue, expiryUnit);

  const handleCreate = async (kind: "passwords" | "notes" | "everything") => {
    if (expirySeconds === null) {
      setError("Expiry timer must be between 1 minute and 24 hours.");
      return;
    }
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const info = await callIpc<ShareLinkInfo>("share_create", {
        kind,
        passwordIds: selectedPwds,
        noteIds: selectedNotes,
        enableTunnel: true,
        label: label.trim() ? label.trim() : null,
        linkExpirySeconds: expirySeconds,
        matchLinkExpiry,
        maxViews,
      });
      onShareInfoChange(info);
      setLabel("");
      setPanelTab("active");
      setNotice(
        `Created global HTTPS share "${info.label}" expiring in ${formatShareDuration(info.link_expiry_seconds)}.`,
      );
      await loadAll();
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setError(null);
    setNotice(null);
    try {
      await callIpc("share_stop_server");
      onShareInfoChange(null);
      setNotice("Stopped Cloudflare tunnel and purged all active links from RAM.");
      await loadAll();
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const handleCopyProtected = async (secret: string, copyLabel: string) => {
    setError(null);
    try {
      await callIpc("security_copy_secret", { secret, label: copyLabel });
      setNotice(`Copied ${copyLabel} (Win+V shielded, 30s auto-wipe).`);
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const handleRevoke = async (shareId: string) => {
    setError(null);
    setRowBusyId(shareId);
    try {
      await callIpc("share_revoke", { shareId });
      if (shareInfo?.share_id === shareId) onShareInfoChange(null);
      setNotice("Share link revoked immediately and wiped from RAM.");
      await loadAll();
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      setRowBusyId(null);
    }
  };

  const handleRevokeAll = async () => {
    setError(null);
    try {
      const count = await callIpc<number>("share_revoke_all");
      onShareInfoChange(null);
      setNotice(`Revoked ${count} active share link(s).`);
      await loadAll();
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const handleExtend = async (shareId: string, addSeconds: number) => {
    setError(null);
    setRowBusyId(shareId);
    try {
      await callIpc<ShareAdminEntryView>("share_extend", { shareId, addSeconds });
      setNotice(`Extended link timer by ${addSeconds >= 3600 ? `${addSeconds / 3600}h` : `${addSeconds / 60}m`} (capped at 24h max).`);
      await refreshAdminDashboard();
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      setRowBusyId(null);
    }
  };

  const handleRegenerateOtp = async (shareId: string) => {
    setError(null);
    setRowBusyId(shareId);
    try {
      const updated = await callIpc<ShareAdminEntryView>("share_regenerate_otp", { shareId });
      if (shareInfo?.share_id === shareId && updated.otp) {
        onShareInfoChange({ ...shareInfo, otp: updated.otp });
      }
      setNotice(`Generated a fresh 6-digit OTP for "${updated.label}".`);
      await refreshAdminDashboard();
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      setRowBusyId(null);
    }
  };

  const handleClearHistory = async () => {
    setError(null);
    try {
      await callIpc("share_clear_history");
      await refreshAdminDashboard();
      setNotice("Cleared share history metadata.");
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const elapsedSinceSync = Math.max(0, tickNowSecs - lastSyncSecs);
  const activeEntries = dashboard?.active ?? [];
  const historyEntries = dashboard?.history ?? [];

  return (
    <div className="h-full overflow-y-auto overflow-x-hidden bg-[var(--bg-canvas)] px-7 py-6">
      <div className="w-full space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-hairline)] pb-4">
          <div className="min-w-0">
            <h2 className="text-[20px] font-semibold text-[var(--text-primary)]">
              Zero-Knowledge Global Share (Cloudflare HTTPS)
            </h2>
            <p className="text-[13.5px] text-[var(--text-secondary)]">
              Custom expiry timers (minutes/hours) · Live auto-refresh wipe on expiration · Admin link management.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Badge tone={status?.cloudflared_available ? "emerald" : "warning"}>
              <Globe size={13} />
              {status?.cloudflared_available ? "Cloudflare Ready" : "CLI Setup Needed"}
            </Badge>
            {status?.running && (
              <Button size="sm" variant="danger" onClick={handleStop}>
                <StopCircle size={15} />
                Stop Tunnel &amp; Purge
              </Button>
            )}
          </div>
        </div>

        {status && !status.cloudflared_available && (
          <div className="rounded-[8px] border border-amber-500/30 bg-amber-500/10 px-4 py-3 flex flex-wrap items-center justify-between gap-3">
            <div className="text-[12.5px] text-[var(--text-primary)] min-w-0 flex-1">
              Install official <strong>Cloudflare Tunnel (`cloudflared`)</strong> to generate
              global temporary <code className="font-secret">https://*.trycloudflare.com</code>{" "}
              links.
            </div>
            <Button
              size="sm"
              variant="primary"
              disabled={installingCf}
              onClick={handleInstallCf}
              className="shrink-0"
            >
              <CloudArrowDown size={15} />
              {installingCf ? "Downloading…" : "Install Cloudflare CLI"}
            </Button>
          </div>
        )}

        {error && (
          <div className="rounded-[8px] border border-red-500/25 bg-red-500/10 px-3 py-2.5 text-[12px] text-[var(--danger)] break-words">
            {error}
          </div>
        )}
        {notice && (
          <div className="rounded-[8px] border border-emerald-500/25 bg-emerald-500/10 px-3 py-2 text-[12px] text-[var(--accent-primary)]">
            {notice}
          </div>
        )}

        {shareInfo && (
          <div className="rounded-[8px] bg-[var(--bg-surface)] border border-emerald-500/35 p-4 space-y-3 min-w-0">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShareNetwork size={18} className="text-[var(--accent-primary)]" />
                <span className="text-[14px] font-semibold text-[var(--text-primary)]">
                  Latest Share: {shareInfo.label}
                </span>
              </div>
              <Badge tone="emerald">
                Timer {formatShareDuration(shareInfo.link_expiry_seconds)} · {shareInfo.max_views}{" "}
                view{shareInfo.max_views === 1 ? "" : "s"}
              </Badge>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div className="md:col-span-2 min-w-0 rounded-[6px] bg-[var(--bg-canvas)] border border-[var(--border-hairline)] px-3 py-2 flex items-center justify-between gap-2">
                <span className="font-secret text-[11.5px] text-[var(--text-primary)] truncate selectable min-w-0 flex-1">
                  {shareInfo.link}
                </span>
                <Button
                  size="sm"
                  variant="primary"
                  onClick={() => handleCopyProtected(shareInfo.link, "One-Time Share Link")}
                  className="shrink-0"
                >
                  <Copy size={14} />
                  Copy Link
                </Button>
              </div>
              <div className="rounded-[6px] bg-[var(--bg-canvas)] border border-[var(--border-hairline)] px-3 py-2 flex items-center justify-between">
                <span className="text-[11px] uppercase text-[var(--text-muted)]">OTP</span>
                <span className="font-secret text-[16px] font-semibold text-[var(--accent-primary)] selectable">
                  {shareInfo.otp}
                </span>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => handleCopyProtected(shareInfo.otp, "One-Time Share OTP")}
                >
                  <Copy size={14} />
                </Button>
              </div>
            </div>
          </div>
        )}

        {/* Expiry Timer & Security Policy Controls */}
        <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Clock size={16} className="text-[var(--accent-primary)]" />
              <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                Link Timer &amp; Access Policy
              </span>
            </div>
            <Badge tone={expirySeconds === null ? "danger" : "emerald"}>
              {expirySeconds === null ? "Range: 1m – 24h" : `Expires in ${formatShareDuration(expirySeconds)}`}
            </Badge>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 items-end">
            <div className="lg:col-span-5 space-y-1.5">
              <FieldLabel>Custom Expiry Duration (Minutes / Hours)</FieldLabel>
              <div className="flex flex-wrap items-center gap-1.5">
                {EXPIRY_PRESETS.map((p) => {
                  const active = expiryValue === p.value && expiryUnit === p.unit;
                  return (
                    <button
                      key={p.label}
                      type="button"
                      onClick={() => {
                        setExpiryValue(p.value);
                        setExpiryUnit(p.unit);
                      }}
                      className={`px-2.5 py-1 rounded-[6px] text-[11.5px] font-medium border cursor-pointer ${
                        active
                          ? "bg-[var(--bg-selected)] border-emerald-500/40 text-[var(--accent-primary)]"
                          : "bg-[var(--bg-canvas)] border-[var(--border-hairline)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                      }`}
                    >
                      {p.label}
                    </button>
                  );
                })}
                <div className="flex items-center gap-1.5 ml-1">
                  <TextInput
                    type="number"
                    min={1}
                    max={expiryUnit === "hours" ? 24 : 1440}
                    value={expiryValue}
                    onChange={(e) => setExpiryValue(Number(e.target.value))}
                    className="w-20 py-1 font-secret text-[12px] text-center"
                  />
                  <select
                    value={expiryUnit}
                    onChange={(e) => setExpiryUnit(e.target.value as "minutes" | "hours")}
                    className="rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2 py-1 text-[12px] text-[var(--text-primary)]"
                  >
                    <option value="minutes">Minutes</option>
                    <option value="hours">Hours</option>
                  </select>
                </div>
              </div>
            </div>

            <div className="lg:col-span-2">
              <FieldLabel>Max Views</FieldLabel>
              <select
                value={maxViews}
                onChange={(e) => setMaxViews(Number(e.target.value))}
                className="w-full rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)]"
              >
                <option value={1}>1 (Burn after read)</option>
                <option value={2}>2 views</option>
                <option value={3}>3 views</option>
                <option value={5}>5 views</option>
              </select>
            </div>

            <div className="lg:col-span-2">
              <FieldLabel>OTP Window</FieldLabel>
              <select
                value={matchLinkExpiry ? "match" : "strict"}
                onChange={(e) => setMatchLinkExpiry(e.target.value === "match")}
                className="w-full rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)]"
              >
                <option value="match">Match link timer</option>
                <option value="strict">Strict 2 min OTP</option>
              </select>
            </div>

            <div className="lg:col-span-3">
              <FieldLabel htmlFor="share-label">Admin Label (Optional)</FieldLabel>
              <TextInput
                id="share-label"
                value={label}
                maxLength={60}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="e.g. Dev Staging Login"
                className="py-1.5 text-[12px]"
              />
            </div>
          </div>
        </div>

        {/* Item Pickers */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="min-w-0 rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] flex flex-col max-h-[260px]">
            <div className="px-4 py-2.5 border-b border-[var(--border-hairline)] flex items-center justify-between gap-2">
              <span className="text-[12.5px] font-semibold truncate">
                Passwords ({selectedPwds.length} selected)
              </span>
              <Button
                size="sm"
                variant="primary"
                disabled={
                  busy ||
                  expirySeconds === null ||
                  selectedPwds.length === 0 ||
                  !status?.cloudflared_available
                }
                onClick={() => handleCreate("passwords")}
                className="shrink-0"
              >
                <LinkSimple size={14} />
                {busy ? "Creating…" : "Share Global"}
              </Button>
            </div>
            <div className="flex-1 overflow-y-auto p-2 space-y-1">
              {passwords.map((p) => {
                const checked = selectedPwds.includes(p.id);
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => toggleId(selectedPwds, setSelectedPwds, p.id)}
                    className="w-full min-w-0 flex items-center gap-2.5 px-2.5 py-1.5 rounded-[6px] hover:bg-[var(--bg-hover)] text-left cursor-pointer"
                  >
                    {checked ? (
                      <CheckSquare size={16} className="text-[var(--accent-primary)] shrink-0" />
                    ) : (
                      <Square size={16} className="text-[var(--text-muted)] shrink-0" />
                    )}
                    <span className="truncate text-[12.5px] text-[var(--text-primary)]">
                      {p.website}
                    </span>
                    <span className="truncate text-[11px] text-[var(--text-muted)] ml-auto">
                      {p.username}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="min-w-0 rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] flex flex-col max-h-[260px]">
            <div className="px-4 py-2.5 border-b border-[var(--border-hairline)] flex items-center justify-between gap-2">
              <span className="text-[12.5px] font-semibold truncate">
                Secure Notes ({selectedNotes.length} selected)
              </span>
              <Button
                size="sm"
                variant="primary"
                disabled={
                  busy ||
                  expirySeconds === null ||
                  selectedNotes.length === 0 ||
                  !status?.cloudflared_available
                }
                onClick={() => handleCreate("notes")}
                className="shrink-0"
              >
                <LinkSimple size={14} />
                {busy ? "Creating…" : "Share Global"}
              </Button>
            </div>
            <div className="flex-1 overflow-y-auto p-2 space-y-1">
              {notes.map((n) => {
                const checked = selectedNotes.includes(n.id);
                return (
                  <button
                    key={n.id}
                    type="button"
                    onClick={() => toggleId(selectedNotes, setSelectedNotes, n.id)}
                    className="w-full min-w-0 flex items-center gap-2.5 px-2.5 py-1.5 rounded-[6px] hover:bg-[var(--bg-hover)] text-left cursor-pointer"
                  >
                    {checked ? (
                      <CheckSquare size={16} className="text-[var(--accent-primary)] shrink-0" />
                    ) : (
                      <Square size={16} className="text-[var(--text-muted)] shrink-0" />
                    )}
                    <span className="truncate text-[12.5px] text-[var(--text-primary)]">
                      {n.title}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        <div className="flex justify-end">
          <Button
            variant="secondary"
            disabled={
              busy ||
              expirySeconds === null ||
              !status?.cloudflared_available ||
              (passwords.length === 0 && notes.length === 0)
            }
            onClick={() => handleCreate("everything")}
          >
            {busy
              ? "Starting Cloudflare Tunnel…"
              : `Share Everything Globally (${passwords.length + notes.length} items)`}
          </Button>
        </div>

        {/* Admin Share Management Panel */}
        <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] pb-3">
            <div className="flex items-center gap-2">
              <ShareNetwork size={18} className="text-[var(--accent-primary)]" />
              <div>
                <h3 className="text-[14.5px] font-semibold text-[var(--text-primary)]">
                  Admin Share Management Panel
                </h3>
                <p className="text-[11.5px] text-[var(--text-secondary)]">
                  Monitor live countdowns, extend timers, rotate OTPs, or revoke links instantly.
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2 flex-wrap">
              <Badge tone={activeEntries.length > 0 ? "emerald" : "neutral"}>
                {activeEntries.length} Active
              </Badge>
              <Button size="sm" variant="secondary" onClick={() => void refreshAdminDashboard()}>
                <ArrowsClockwise size={13} />
                Refresh
              </Button>
              {activeEntries.length > 0 && (
                <Button size="sm" variant="danger" onClick={handleRevokeAll}>
                  <Trash size={13} />
                  Revoke All
                </Button>
              )}
            </div>
          </div>

          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div className="inline-flex rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-0.5 gap-1">
              <button
                type="button"
                onClick={() => setPanelTab("active")}
                className={`px-3 py-1 rounded-[5px] text-[12px] cursor-pointer ${
                  panelTab === "active"
                    ? "bg-[var(--bg-selected)] text-[var(--accent-primary)] font-medium"
                    : "text-[var(--text-secondary)]"
                }`}
              >
                Active Links ({activeEntries.length})
              </button>
              <button
                type="button"
                onClick={() => setPanelTab("history")}
                className={`px-3 py-1 rounded-[5px] text-[12px] cursor-pointer ${
                  panelTab === "history"
                    ? "bg-[var(--bg-selected)] text-[var(--accent-primary)] font-medium"
                    : "text-[var(--text-secondary)]"
                }`}
              >
                History ({historyEntries.length})
              </button>
            </div>
            {panelTab === "history" && historyEntries.length > 0 && (
              <Button size="sm" variant="ghost" onClick={handleClearHistory}>
                Clear History
              </Button>
            )}
          </div>

          {panelTab === "active" ? (
            activeEntries.length === 0 ? (
              <div className="rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] py-6 text-center text-[12.5px] text-[var(--text-muted)]">
                No active share links right now. Create a link above to manage its timer and access.
              </div>
            ) : (
              <div className="space-y-2.5">
                {activeEntries.map((item) => {
                  const liveRem = Math.max(0, item.remaining_seconds - elapsedSinceSync);
                  const liveOtpRem = Math.max(0, item.otp_remaining_seconds - elapsedSinceSync);
                  const isBusy = rowBusyId === item.share_id;
                  return (
                    <div
                      key={item.share_id}
                      className="rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5 space-y-2.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="min-w-0 flex items-center gap-2 flex-wrap">
                          <span className="text-[13.5px] font-semibold text-[var(--text-primary)] truncate">
                            {item.label}
                          </span>
                          <Badge tone={statusTone(item.status)}>{statusLabel(item.status)}</Badge>
                          <Badge tone="neutral">{item.item_summary}</Badge>
                        </div>
                        <div className="flex items-center gap-2 font-secret text-[12px]">
                          <Badge tone={liveRem <= 30 ? "danger" : liveRem <= 120 ? "warning" : "emerald"}>
                            <Clock size={12} />
                            {formatShareDuration(liveRem)} left
                          </Badge>
                          <span className="text-[var(--text-secondary)]">
                            {item.views_used}/{item.max_views} views
                          </span>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-[var(--text-muted)]">
                        <span className="font-secret truncate">
                          ID: {item.share_id.slice(0, 8)}… · Created {formatUnixShort(item.created_at_unix)} · OTP{" "}
                          {liveOtpRem > 0 ? `${formatShareDuration(liveOtpRem)} left` : "expired"}
                          {item.failed_attempts > 0 ? ` · ${item.failed_attempts} failed OTP` : ""}
                        </span>
                        <div className="flex flex-wrap items-center gap-1.5">
                          {item.link && (
                            <Button
                              size="sm"
                              variant="secondary"
                              disabled={isBusy}
                              onClick={() => handleCopyProtected(item.link!, "Share Link")}
                            >
                              <Copy size={12} />
                              Copy Link
                            </Button>
                          )}
                          {item.otp && (
                            <Button
                              size="sm"
                              variant="secondary"
                              disabled={isBusy}
                              onClick={() => handleCopyProtected(item.otp!, "Share OTP")}
                            >
                              <Key size={12} />
                              OTP ({item.otp})
                            </Button>
                          )}
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={isBusy}
                            onClick={() => handleExtend(item.share_id, 900)}
                          >
                            +15m
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={isBusy}
                            onClick={() => handleExtend(item.share_id, 3600)}
                          >
                            +1h
                          </Button>
                          <Button
                            size="sm"
                            variant={item.status === "active" ? "ghost" : "primary"}
                            disabled={isBusy}
                            onClick={() => handleRegenerateOtp(item.share_id)}
                          >
                            New OTP
                          </Button>
                          <Button
                            size="sm"
                            variant="danger"
                            disabled={isBusy}
                            onClick={() => handleRevoke(item.share_id)}
                          >
                            Revoke
                          </Button>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )
          ) : historyEntries.length === 0 ? (
            <div className="rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] py-6 text-center text-[12.5px] text-[var(--text-muted)]">
              No expired, consumed, or revoked shares in this session yet.
            </div>
          ) : (
            <div className="divide-y divide-[var(--border-hairline)] rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] max-h-[260px] overflow-y-auto">
              {historyEntries.map((h) => (
                <div
                  key={`${h.share_id}-${h.ended_at_unix ?? 0}`}
                  className="px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-[12px]"
                >
                  <div className="min-w-0 flex items-center gap-2 flex-wrap">
                    <span className="font-medium text-[var(--text-primary)] truncate">
                      {h.label}
                    </span>
                    <Badge tone={statusTone(h.status)}>{statusLabel(h.status)}</Badge>
                    <span className="text-[11px] text-[var(--text-muted)]">{h.item_summary}</span>
                  </div>
                  <div className="font-secret text-[11px] text-[var(--text-muted)] flex items-center gap-3 shrink-0">
                    <span>
                      {h.views_used}/{h.max_views} views
                    </span>
                    <span>Ended {formatUnixShort(h.ended_at_unix)}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
