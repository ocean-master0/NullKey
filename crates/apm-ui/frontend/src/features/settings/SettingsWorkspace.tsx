import React, { useEffect, useState } from "react";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";
import { ArrowsClockwise, Bug, Check, Copy, Database, Fingerprint, FolderOpen, Key, Moon, Shield, Sun, Trash } from "@phosphor-icons/react";
import { Badge, Button, FieldLabel, TextInput } from "../../components/UiPrimitives";
import { TwoFactorPanel } from "../twofa/TwoFactorPanel";
import { UpdatePanel } from "./UpdatePanel";
import {
  callIpc,
  parseIpcError,
  type AuditListResponse,
  type BehavioralStatusView,
  type CrashReport,
  type DuressStatusView,
  type GeneratedRecoveryKitResult,
  type HardwareAvailabilityView,
  type HardwareSlotKind,
  type HardwareSlotSummary,
  type LauncherSettingsView,
  type ProfilesListResponse,
  type RecoverySlotStatusView,
  type SettingsOverview,
  type SshAgentStatusView,
  type SshPipeMode,
} from "../../lib/ipc";

const PROFILE_DOT_COLORS: Record<string, string> = {
  emerald: "bg-emerald-400",
  sky: "bg-sky-400",
  amber: "bg-amber-400",
  rose: "bg-rose-400",
  violet: "bg-violet-400",
};

interface SettingsWorkspaceProps {
  theme: "dark" | "light";
  onThemeChange: (t: "dark" | "light") => void;
  onAutoLockChange: (mins: number) => void;
  onAuditAcknowledged?: () => void;
  onProfilesChanged?: (next: ProfilesListResponse) => void;
}

export const SettingsWorkspace: React.FC<SettingsWorkspaceProps> = ({
  theme,
  onThemeChange,
  onAutoLockChange,
  onAuditAcknowledged,
  onProfilesChanged,
}) => {
  const [overview, setOverview] = useState<SettingsOverview | null>(null);
  const [behavioral, setBehavioral] = useState<BehavioralStatusView | null>(null);
  const [confirmResetBehavior, setConfirmResetBehavior] = useState(false);
  const [resetBehaviorPwd, setResetBehaviorPwd] = useState("");
  const [autoLockMins, setAutoLockMins] = useState(10);

  const [curPwd, setCurPwd] = useState("");
  const [newPwd, setNewPwd] = useState("");
  const [confirmPwd, setConfirmPwd] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const [auditData, setAuditData] = useState<AuditListResponse | null>(null);
  const [alertsOnly, setAlertsOnly] = useState(false);

  const [crashReports, setCrashReports] = useState<CrashReport[]>([]);
  const [crashDir, setCrashDir] = useState<string>("");
  const [selectedCrashId, setSelectedCrashId] = useState<string | null>(null);
  const [crashBusy, setCrashBusy] = useState(false);

  const [duressConfigured, setDuressConfigured] = useState(false);
  const [duressCurPwd, setDuressCurPwd] = useState("");
  const [duressNewPwd, setDuressNewPwd] = useState("");
  const [duressConfPwd, setDuressConfPwd] = useState("");
  const [duressSeed, setDuressSeed] = useState(true);
  const [duressDisablePwd, setDuressDisablePwd] = useState("");
  const [sshStatus, setSshStatus] = useState<SshAgentStatusView | null>(null);
  const [sshBusy, setSshBusy] = useState(false);
  const [sshSockCopied, setSshSockCopied] = useState(false);
  const [launcherCfg, setLauncherCfg] = useState<LauncherSettingsView | null>(null);
  const [launcherBusy, setLauncherBusy] = useState(false);

  const [hwAvail, setHwAvail] = useState<HardwareAvailabilityView>({
    windows_hello: false,
    fido2: false,
  });
  const [hwSlots, setHwSlots] = useState<HardwareSlotSummary[]>([]);
  const [hwKind, setHwKind] = useState<HardwareSlotKind>("windows_hello");
  const [hwLabel, setHwLabel] = useState("Windows Hello (This PC)");
  const [hwPwd, setHwPwd] = useState("");
  const [hwBypassTotp, setHwBypassTotp] = useState(false);
  const [hwBusy, setHwBusy] = useState(false);
  const [revokeSlotId, setRevokeSlotId] = useState<string | null>(null);
  const [revokePwd, setRevokePwd] = useState("");

  const [recoveryStatus, setRecoveryStatus] = useState<RecoverySlotStatusView | null>(null);
  const [shamirM, setShamirM] = useState(3);
  const [shamirN, setShamirN] = useState(5);
  const [shamirPwd, setShamirPwd] = useState("");
  const [shamirPdfPath, setShamirPdfPath] = useState("");
  const [shamirGenerated, setShamirGenerated] = useState<GeneratedRecoveryKitResult | null>(null);
  const [shamirCopiedIdx, setShamirCopiedIdx] = useState<number | null>(null);
  const [shamirRevokePwd, setShamirRevokePwd] = useState("");

  const [profilesData, setProfilesData] = useState<ProfilesListResponse | null>(null);
  const [newProfName, setNewProfName] = useState("");
  const [newProfColor, setNewProfColor] = useState("sky");
  const [newProfDir, setNewProfDir] = useState("");
  const [renameId, setRenameId] = useState<string | null>(null);
  const [renameName, setRenameName] = useState("");
  const [renameColor, setRenameColor] = useState("emerald");
  const [delProfId, setDelProfId] = useState<string | null>(null);
  const [delProfMode, setDelProfMode] = useState<"unlink" | "delete_files">("unlink");
  const [delProfPwd, setDelProfPwd] = useState("");

  const loadAudit = async (onlyAlerts: boolean) => {
    const res = await callIpc<AuditListResponse>("audit_list", {
      alertsOnly: onlyAlerts,
      limit: 60,
    }).catch(() => null);
    if (res) setAuditData(res);
  };

  const loadHardware = async () => {
    const [avail, slots, rec, profs] = await Promise.all([
      callIpc<HardwareAvailabilityView>("hw_availability").catch(() => ({
        windows_hello: false,
        fido2: false,
      })),
      callIpc<HardwareSlotSummary[]>("hw_slots_list").catch(() => []),
      callIpc<RecoverySlotStatusView>("recovery_status").catch(() => null),
      callIpc<ProfilesListResponse>("profiles_list").catch(() => null),
    ]);
    setHwAvail(avail);
    setHwSlots(slots);
    if (rec) setRecoveryStatus(rec);
    if (profs) setProfilesData(profs);
  };

  const loadCrashReports = async () => {
    const [list, dir] = await Promise.all([
      callIpc<CrashReport[]>("crash_reports_list").catch(() => []),
      callIpc<string>("crash_reports_dir_path").catch(() => ""),
    ]);
    setCrashReports(list);
    setCrashDir(dir);
    setSelectedCrashId((prev) =>
      prev && list.some((r) => r.id === prev) ? prev : (list[0]?.id ?? null),
    );
  };

  const load = async () => {
    const [ov, bh, ds, ssh, lcfg] = await Promise.all([
      callIpc<SettingsOverview>("settings_get_overview"),
      callIpc<BehavioralStatusView>("behavioral_status").catch(() => null),
      callIpc<DuressStatusView>("settings_duress_status").catch(() => null),
      callIpc<SshAgentStatusView>("ssh_agent_status").catch(() => null),
      callIpc<LauncherSettingsView>("settings_get_launcher_config").catch(() => null),
    ]);
    setOverview(ov);
    setBehavioral(bh);
    setDuressConfigured(Boolean(ds?.configured));
    setSshStatus(ssh);
    setLauncherCfg(lcfg);
    setAutoLockMins(ov.auto_lock_minutes);
    await Promise.all([loadAudit(alertsOnly), loadHardware(), loadCrashReports()]);
  };

  useEffect(() => {
    load().catch((e2) => setErr(parseIpcError(e2).message));
  }, []);

  const handleSaveTheme = async (next: "dark" | "light") => {
    setErr(null);
    try {
      await callIpc("settings_set_theme", { theme: next });
      onThemeChange(next);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleSaveLauncherConfig = async (
    patch: Partial<{
      minimize_to_tray: boolean;
      lock_on_minimize: boolean;
      autotype_enabled: boolean;
      launcher_shortcut: string;
    }>,
  ) => {
    if (!launcherCfg || launcherBusy) return;
    setLauncherBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const next = await callIpc<LauncherSettingsView>("settings_set_launcher_config", {
        request: {
          minimize_to_tray: patch.minimize_to_tray ?? launcherCfg.minimize_to_tray,
          lock_on_minimize: patch.lock_on_minimize ?? launcherCfg.lock_on_minimize,
          autotype_enabled: patch.autotype_enabled ?? launcherCfg.autotype_enabled,
          launcher_shortcut: patch.launcher_shortcut ?? launcherCfg.launcher_shortcut,
        },
      });
      setLauncherCfg(next);
      setMsg(
        next.hotkey_registered
          ? `System Tray & Quick Launcher saved (hotkey ${next.launcher_shortcut} active).`
          : "System Tray & Auto-Type settings saved (check shortcut conflict warning below).",
      );
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    } finally {
      setLauncherBusy(false);
    }
  };

  const handleSaveSshConfig = async (enabled: boolean, pipeMode: SshPipeMode) => {
    setSshBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const next = await callIpc<SshAgentStatusView>("ssh_agent_set_config", {
        enabled,
        pipeMode,
      });
      setSshStatus(next);
      setMsg(
        next.enabled
          ? next.running
            ? `Encrypted SSH Agent active on ${next.pipe_path ?? "named pipe"} (${next.loaded_key_count} keys in RAM).`
            : "Encrypted SSH Agent enabled (check pipe status below)."
          : "Encrypted SSH Agent stopped and in-memory keys wiped.",
      );
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    } finally {
      setSshBusy(false);
    }
  };

  const handleCopySshEnv = async (pipePath: string) => {
    try {
      await callIpc("security_copy_secret", {
        secret: `$env:SSH_AUTH_SOCK = "${pipePath}"`,
        label: "SSH_AUTH_SOCK PowerShell Snippet",
      });
      setSshSockCopied(true);
      setTimeout(() => setSshSockCopied(false), 2000);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleRebindSshPipe = async (pipeMode: SshPipeMode) => {
    setSshBusy(true);
    setErr(null);
    setMsg(null);
    try {
      await callIpc<SshAgentStatusView>("ssh_agent_set_config", {
        enabled: false,
        pipeMode,
      });
      const next = await callIpc<SshAgentStatusView>("ssh_agent_set_config", {
        enabled: true,
        pipeMode,
      });
      setSshStatus(next);
      setMsg(
        next.running
          ? `Re-bound Encrypted SSH Agent pipe on ${next.pipe_path ?? "named pipe"}.`
          : "Re-bind attempted — inspect status or pipe error below.",
      );
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    } finally {
      setSshBusy(false);
    }
  };

  const handleSaveLock = async () => {
    setErr(null);
    try {
      const mins = await callIpc<number>("settings_set_auto_lock", { minutes: autoLockMins });
      setAutoLockMins(mins);
      onAutoLockChange(mins);
      setMsg(`Auto-lock timeout updated to ${mins} minutes.`);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleRotate = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    if (newPwd !== confirmPwd) {
      setErr("New master passwords do not match.");
      return;
    }
    try {
      await callIpc("settings_rotate_master_password", {
        currentPassword: curPwd,
        newPassword: newPwd,
      });
      setCurPwd("");
      setNewPwd("");
      setConfirmPwd("");
      setMsg("Master Password rotated instantaneously via Two-Tier KEK re-wrap.");
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleBackup = async () => {
    setErr(null);
    try {
      const dest = await callIpc<string>("settings_local_backup");
      setMsg(`Atomic SQLite backup created at: ${dest}`);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleConfigureDuress = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    if (duressNewPwd !== duressConfPwd) {
      setErr("Duress password and confirmation do not match.");
      return;
    }
    try {
      await callIpc("settings_configure_duress", {
        currentPassword: duressCurPwd,
        duressPassword: duressNewPwd,
        seedRealistic: duressSeed,
      });
      setDuressCurPwd("");
      setDuressNewPwd("");
      setDuressConfPwd("");
      setDuressConfigured(true);
      setMsg("Duress Password & isolated Decoy Vault configured cleanly.");
      await loadAudit(alertsOnly);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleDisableDuress = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    try {
      await callIpc("settings_disable_duress", {
        currentPassword: duressDisablePwd,
      });
      setDuressDisablePwd("");
      setDuressConfigured(false);
      setMsg("Duress Decoy Vault securely wiped and disabled.");
      await loadAudit(alertsOnly);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleAckAudit = async () => {
    if (!auditData) return;
    setErr(null);
    try {
      await callIpc("audit_acknowledge", { lastSeq: auditData.report.last_seq });
      await loadAudit(alertsOnly);
      onAuditAcknowledged?.();
      setMsg("Security audit alerts acknowledged.");
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleRefreshCrashReports = async () => {
    setCrashBusy(true);
    setErr(null);
    try {
      await loadCrashReports();
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    } finally {
      setCrashBusy(false);
    }
  };

  const handleClearCrashReports = async () => {
    setCrashBusy(true);
    setErr(null);
    try {
      const count = await callIpc<number>("crash_reports_clear");
      setCrashReports([]);
      setSelectedCrashId(null);
      setMsg(`Cleared ${count} saved crash report(s).`);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    } finally {
      setCrashBusy(false);
    }
  };

  const handleCopyCrashReport = async (rep: CrashReport) => {
    setErr(null);
    try {
      const text = [
        `NullKey Crash Report #${rep.id}`,
        `Timestamp (UTC): ${rep.timestamp_utc}`,
        `Version: ${rep.app_version} (${rep.os})`,
        `Source: ${rep.source}`,
        `Location: ${rep.location}`,
        `Message: ${rep.message}`,
        rep.details ? `\nDetails:\n${rep.details}` : "",
      ]
        .filter(Boolean)
        .join("\n");
      await callIpc("security_copy_secret", {
        secret: text,
        label: "Crash Report",
      });
      setMsg(`Copied crash report #${rep.id} (sanitized, no secrets).`);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleEnrollHw = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    setHwBusy(true);
    try {
      const slot = await callIpc<HardwareSlotSummary>("hw_enroll_slot", {
        kind: hwKind,
        label: hwLabel.trim(),
        currentPassword: hwPwd,
        bypassTotp: hwBypassTotp,
      });
      setHwPwd("");
      await Promise.all([loadHardware(), loadAudit(alertsOnly)]);
      setMsg(`Enrolled hardware quick-unlock slot '${slot.label}'.`);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    } finally {
      setHwBusy(false);
    }
  };

  const handleRevokeHw = async (slotId: string) => {
    setErr(null);
    setMsg(null);
    try {
      await callIpc("hw_revoke_slot", {
        slotId,
        currentPassword: revokePwd,
      });
      setRevokeSlotId(null);
      setRevokePwd("");
      await Promise.all([loadHardware(), loadAudit(alertsOnly)]);
      setMsg("Hardware quick-unlock slot permanently revoked.");
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleGenerateShamir = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    try {
      const res = await callIpc<GeneratedRecoveryKitResult>("recovery_generate_kit", {
        currentPassword: shamirPwd,
        threshold: shamirM,
        totalShares: shamirN,
        pdfPath: shamirPdfPath.trim() || null,
      });
      setShamirGenerated(res);
      setShamirPwd("");
      await Promise.all([loadHardware(), loadAudit(alertsOnly)]);
      setMsg(
        res.pdf_path
          ? `Generated ${res.threshold}-of-${res.total_shares} Shamir Recovery Kit & PDF (${res.pdf_path}). Previous kits revoked.`
          : `Generated ${res.threshold}-of-${res.total_shares} Shamir Recovery Kit (Set ${res.set_id_hex}). Previous kits revoked.`,
      );
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleRevokeShamir = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    try {
      await callIpc("recovery_revoke_kit", { currentPassword: shamirRevokePwd });
      setShamirRevokePwd("");
      setShamirGenerated(null);
      await Promise.all([loadHardware(), loadAudit(alertsOnly)]);
      setMsg("Active Shamir Recovery Kit revoked cleanly.");
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleCreateProfileInSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    try {
      const next = await callIpc<ProfilesListResponse>("profiles_create", {
        name: newProfName.trim(),
        color: newProfColor,
        customDir: newProfDir.trim() || null,
        switchImmediately: false,
      });
      setProfilesData(next);
      onProfilesChanged?.(next);
      setNewProfName("");
      setNewProfDir("");
      setMsg("New isolated vault profile created cleanly.");
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleRenameProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!renameId) return;
    setErr(null);
    try {
      const next = await callIpc<ProfilesListResponse>("profiles_rename", {
        profileId: renameId,
        newName: renameName.trim(),
        newColor: renameColor,
      });
      setProfilesData(next);
      onProfilesChanged?.(next);
      setRenameId(null);
      setMsg("Profile updated.");
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleDeleteProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!delProfId) return;
    setErr(null);
    try {
      const next = await callIpc<ProfilesListResponse>("profiles_delete", {
        profileId: delProfId,
        mode: delProfMode,
        masterPassword: delProfPwd,
      });
      setProfilesData(next);
      onProfilesChanged?.(next);
      setDelProfId(null);
      setDelProfPwd("");
      setMsg(
        delProfMode === "delete_files"
          ? "Profile unlinked and vault files deleted."
          : "Profile unlinked from registry (files preserved on disk).",
      );
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleSetBehavioralMode = async (mode: "off" | "balanced" | "strict") => {
    setErr(null);
    try {
      const next = await callIpc<BehavioralStatusView>("behavioral_set_mode", { mode });
      setBehavioral(next);
      setMsg(`Behavioral Protection set to "${mode}" mode.`);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleResetBehavioral = async () => {
    setErr(null);
    if (!resetBehaviorPwd) {
      setErr("Enter your Master Password to confirm resetting the behavioral baseline.");
      return;
    }
    try {
      const next = await callIpc<BehavioralStatusView>("behavioral_reset_profile", {
        masterPassword: resetBehaviorPwd,
      });
      setBehavioral(next);
      setResetBehaviorPwd("");
      setConfirmResetBehavior(false);
      setMsg("Behavioral baseline wiped. Re-calibrating cleanly from new sessions.");
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleToggleCaptureShield = async (enabled: boolean) => {
    setErr(null);
    try {
      await callIpc("settings_set_capture_protection", { enabled });
      await load();
      setMsg(
        enabled
          ? "Win32 Screen Capture Shield enabled (window hidden from screenshots & screen share)."
          : "Screen Capture Shield turned off.",
      );
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleToggleWinLock = async (enabled: boolean) => {
    setErr(null);
    try {
      await callIpc("settings_set_lock_on_win_lock", { enabled });
      await load();
      setMsg(
        enabled
          ? "Vault will lock instantaneously when you lock Windows (Win + L)."
          : "Auto-lock on Windows session lock disabled.",
      );
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  return (
    <div className="h-full overflow-y-auto bg-[var(--bg-canvas)] px-7 py-6">
      <div className="w-full space-y-5">
        <div className="border-b border-[var(--border-hairline)] pb-4">
          <h2 className="text-[20px] font-semibold text-[var(--text-primary)]">
            Settings, 2FA & Post-Quantum Keys
          </h2>
          <p className="text-[13.5px] text-[var(--text-secondary)]">
            Configure security timeout, theme preference, TOTP 2FA, and Master KEK rotation.
          </p>
        </div>

        {err && (
          <div className="rounded-[8px] border border-red-500/25 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)]">
            {err}
          </div>
        )}
        {msg && (
          <div className="rounded-[8px] border border-emerald-500/25 bg-emerald-500/10 px-3 py-2 text-[12px] text-[var(--accent-primary)] selectable">
            {msg}
          </div>
        )}

        {/* Two-Factor Auth */}
        <TwoFactorPanel />

        {/* Security & Appearance */}
        <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <div className="text-[13.5px] font-semibold text-[var(--text-primary)]">
                Appearance Theme
              </div>
              <div className="text-[12px] text-[var(--text-secondary)]">
                Obsidian Dark Neutral or Crisp Light Mode
              </div>
            </div>
            <div className="flex gap-1.5">
              <Button
                size="sm"
                variant={theme === "dark" ? "primary" : "secondary"}
                onClick={() => handleSaveTheme("dark")}
              >
                <Moon size={14} />
                Obsidian Dark
              </Button>
              <Button
                size="sm"
                variant={theme === "light" ? "primary" : "secondary"}
                onClick={() => handleSaveTheme("light")}
              >
                <Sun size={14} />
                Crisp Light
              </Button>
            </div>
          </div>

          <div className="pt-4 border-t border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-[13.5px] font-semibold text-[var(--text-primary)]">
                Inactivity Auto-Lock & Windows Suspend Lock
              </div>
              <div className="text-[12px] text-[var(--text-secondary)]">
                Sleep/hibernate locks instantly via Win32 WM_POWERBROADCAST.
              </div>
            </div>
            <div className="flex items-center gap-2">
              <input
                type="number"
                min={1}
                max={240}
                value={autoLockMins}
                onChange={(e) => setAutoLockMins(Number(e.target.value))}
                className="w-20 rounded-[6px] bg-[var(--bg-canvas)] border border-[var(--border-hairline)] px-2.5 py-1 font-secret text-center"
              />
              <span className="text-[12px] text-[var(--text-secondary)]">min</span>
              <Button size="sm" variant="secondary" onClick={handleSaveLock}>
                Apply
              </Button>
            </div>
          </div>

          {overview && (
            <>
              <div className="pt-4 border-t border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="text-[13.5px] font-semibold text-[var(--text-primary)]">
                    Win32 Screen Capture & Screenshot Shield
                  </div>
                  <div className="text-[12px] text-[var(--text-secondary)]">
                    Blocks OBS, Zoom, Snipping Tool & capture malware via SetWindowDisplayAffinity.
                  </div>
                </div>
                <Button
                  size="sm"
                  variant={overview.capture_protection_enabled ? "primary" : "secondary"}
                  onClick={() => handleToggleCaptureShield(!overview.capture_protection_enabled)}
                >
                  {overview.capture_protection_enabled ? "Shield Active" : "Shield Off"}
                </Button>
              </div>

              <div className="pt-4 border-t border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="text-[13.5px] font-semibold text-[var(--text-primary)]">
                    Lock Vault on Windows Lock (Win + L)
                  </div>
                  <div className="text-[12px] text-[var(--text-secondary)]">
                    Wipes DEK & locks NullKey immediately when workstation locks via WTS_SESSION_LOCK.
                  </div>
                </div>
                <Button
                  size="sm"
                  variant={overview.lock_on_win_lock ? "primary" : "secondary"}
                  onClick={() => handleToggleWinLock(!overview.lock_on_win_lock)}
                >
                  {overview.lock_on_win_lock ? "Enabled" : "Disabled"}
                </Button>
              </div>

              <div className="pt-4 border-t border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="text-[13.5px] font-semibold text-[var(--text-primary)]">
                    Win+V Clipboard History &amp; Cloud Sync Shield
                  </div>
                  <div className="text-[12px] text-[var(--text-secondary)]">
                    Marks copied secrets with CanIncludeInClipboardHistory=0 &amp; CanUploadToCloudClipboard=0 alongside 30s auto-wipe.
                  </div>
                </div>
                <Badge tone={overview.clipboard_privacy_shield_active ? "emerald" : "neutral"}>
                  {overview.clipboard_privacy_shield_active ? "Win+V Blocked" : "OS Default"}
                </Badge>
              </div>
            </>
          )}
        </div>

        {/* Built-In Encrypted SSH Agent (Doc 29 Part B) */}
        {sshStatus && (
          <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-hairline)] pb-3">
              <div className="flex items-center gap-2">
                <Key size={18} className="text-[var(--accent-primary)]" />
                <div>
                  <h3 className="text-[14px] font-semibold text-[var(--text-primary)]">
                    Built-In Encrypted SSH Agent (Named Pipe)
                  </h3>
                  <div className="text-[12px] text-[var(--text-secondary)]">
                    Serves File Locker SSH keys directly to git &amp; ssh without plaintext private keys in ~/.ssh.
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <Badge tone={sshStatus.running ? "emerald" : sshStatus.enabled ? "warning" : "neutral"}>
                  {sshStatus.running ? "Listening" : sshStatus.enabled ? "Stopped / Error" : "Disabled"}
                </Badge>
                {sshStatus.running && (
                  <Badge tone="neutral">
                    {sshStatus.loaded_key_count} key{sshStatus.loaded_key_count === 1 ? "" : "s"} · {sshStatus.sign_count} signed
                  </Badge>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-[13px] font-medium text-[var(--text-primary)]">
                  Start SSH Named Pipe server when vault is unlocked
                </div>
                <div className="text-[12px] text-[var(--text-secondary)]">
                  Mark individual keys in the Vault Files workspace with &ldquo;Serve via SSH Agent&rdquo;.
                </div>
              </div>
              <div className="flex items-center gap-2">
                {sshStatus.enabled && (
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={sshBusy}
                    onClick={() => handleRebindSshPipe(sshStatus.pipe_mode)}
                  >
                    Re-bind Pipe
                  </Button>
                )}
                <Button
                  variant={sshStatus.enabled ? "secondary" : "primary"}
                  size="sm"
                  disabled={sshBusy}
                  onClick={() => handleSaveSshConfig(!sshStatus.enabled, sshStatus.pipe_mode)}
                >
                  {sshBusy ? "Applying…" : sshStatus.enabled ? "Disable SSH Agent" : "Enable SSH Agent"}
                </Button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 items-end">
              <div>
                <FieldLabel htmlFor="ssh-pipe-mode">Named Pipe Binding Mode</FieldLabel>
                <select
                  id="ssh-pipe-mode"
                  value={sshStatus.pipe_mode}
                  disabled={sshBusy}
                  onChange={(e) =>
                    handleSaveSshConfig(sshStatus.enabled, e.target.value as SshPipeMode)
                  }
                  className="w-full rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-2 text-[12.5px] text-[var(--text-primary)]"
                >
                  <option value="auto">Auto (OpenSSH standard pipe, fallback NullKey pipe)</option>
                  <option value="openssh_only">OpenSSH Standard Pipe Only (\\.\pipe\openssh-ssh-agent)</option>
                  <option value="nullkey_only">NullKey Pipe Only (\\.\pipe\nullkey-ssh-agent)</option>
                </select>
              </div>
              {sshStatus.pipe_path && (
                <div className="flex items-center gap-2">
                  <code className="flex-1 min-w-0 truncate rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2.5 py-2 text-[11.5px] font-secret text-[var(--text-primary)]">
                    {sshStatus.pipe_path}
                  </code>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => handleCopySshEnv(sshStatus.pipe_path!)}
                  >
                    {sshSockCopied ? <Check size={13} /> : <Copy size={13} />}
                    {sshSockCopied ? "Copied" : "Copy $env:SSH_AUTH_SOCK"}
                  </Button>
                </div>
              )}
            </div>

            {sshStatus.fallback_used && sshStatus.pipe_path && (
              <div className="rounded-[6px] border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[12px] text-amber-200">
                Windows built-in OpenSSH agent service already owns <code className="font-secret">openssh-ssh-agent</code>,
                so NullKey bound <code className="font-secret">{sshStatus.pipe_path}</code>. Copy the{" "}
                <code className="font-secret">$env:SSH_AUTH_SOCK</code> snippet above for shells that use this agent.
              </div>
            )}

            {sshStatus.last_error && (
              <div className="rounded-[6px] border border-red-500/30 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)] break-words">
                {sshStatus.last_error}
              </div>
            )}
          </div>
        )}

        {/* System Tray, Global Quick-Launcher & Opt-In Auto-Type (Doc 31) */}
        {launcherCfg && (
          <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-hairline)] pb-3">
              <div>
                <h3 className="text-[14px] font-semibold text-[var(--text-primary)]">
                  System Tray, Global Quick-Launcher &amp; Auto-Type
                </h3>
                <div className="text-[12px] text-[var(--text-secondary)]">
                  Keep NullKey ready in Windows tray, open floating search anywhere, and opt in to direct keystroke fill.
                </div>
              </div>
              <Badge tone={launcherCfg.hotkey_registered ? "emerald" : "warning"}>
                {launcherCfg.hotkey_registered ? "Hotkey Active" : "Hotkey Unavailable"}
              </Badge>
            </div>

            <div className="space-y-3 text-[12.5px]">
              <label className="flex items-center justify-between gap-3 cursor-pointer">
                <span className="text-[var(--text-primary)]">
                  Close button minimizes NullKey to Windows System Tray (instead of quitting)
                </span>
                <input
                  type="checkbox"
                  checked={launcherCfg.minimize_to_tray}
                  disabled={launcherBusy}
                  onChange={(e) =>
                    handleSaveLauncherConfig({ minimize_to_tray: e.target.checked })
                  }
                  className="accent-emerald-500"
                />
              </label>

              <label className="flex items-center justify-between gap-3 cursor-pointer">
                <span className="text-[var(--text-primary)]">
                  Lock Vault immediately when minimized/hidden to tray
                </span>
                <input
                  type="checkbox"
                  checked={launcherCfg.lock_on_minimize}
                  disabled={launcherBusy}
                  onChange={(e) =>
                    handleSaveLauncherConfig({ lock_on_minimize: e.target.checked })
                  }
                  className="accent-emerald-500"
                />
              </label>

              <label className="flex items-center justify-between gap-3 cursor-pointer">
                <div>
                  <div className="text-[var(--text-primary)] font-medium">
                    Enable Opt-In Keyboard Auto-Type (Win32 SendInput)
                  </div>
                  <div className="text-[11.5px] text-[var(--text-secondary)]">
                    Types &#123;USERNAME&#125;&#123;TAB&#125;&#123;PASSWORD&#125; directly into the captured window — never touches clipboard or Win+V.
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={launcherCfg.autotype_enabled}
                  disabled={launcherBusy}
                  onChange={(e) =>
                    handleSaveLauncherConfig({ autotype_enabled: e.target.checked })
                  }
                  className="accent-emerald-500 shrink-0"
                />
              </label>
            </div>

            <div className="max-w-sm">
              <FieldLabel htmlFor="launcher-hotkey">Global Quick-Launcher Hotkey</FieldLabel>
              <select
                id="launcher-hotkey"
                value={launcherCfg.launcher_shortcut}
                disabled={launcherBusy}
                onChange={(e) =>
                  handleSaveLauncherConfig({ launcher_shortcut: e.target.value })
                }
                className="w-full rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-2 text-[12.5px] text-[var(--text-primary)]"
              >
                <option value="CommandOrControl+Shift+Space">Ctrl + Shift + Space (Default)</option>
                <option value="Ctrl+Alt+K">Ctrl + Alt + K</option>
                <option value="Ctrl+Shift+K">Ctrl + Shift + K</option>
                <option value="Ctrl+Alt+Space">Ctrl + Alt + Space</option>
                <option value="Alt+Space">Alt + Space</option>
              </select>
            </div>

            {launcherCfg.hotkey_error && (
              <div className="rounded-[6px] border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[12px] text-amber-200">
                {launcherCfg.hotkey_error}
              </div>
            )}
          </div>
        )}

        {/* Behavioral Protection Guard (Doc 14) */}
        {behavioral && (
          <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-hairline)] pb-3">
              <div className="flex items-center gap-2">
                <Fingerprint size={18} className="text-[var(--accent-primary)]" />
                <div>
                  <h3 className="text-[14px] font-semibold text-[var(--text-primary)]">
                    Continuous Behavioral Guard (Mouse & Typing Rhythm)
                  </h3>
                  <div className="text-[12px] text-[var(--text-secondary)]">
                    Zero keylogging — encrypts anonymous movement/cadence timing under Vault DEK.
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <Badge
                  tone={
                    behavioral.mode === "off"
                      ? "neutral"
                      : behavioral.calibrated
                        ? behavioral.trust_score >= 70
                          ? "emerald"
                          : "warning"
                        : "neutral"
                  }
                >
                  {behavioral.status_label}
                </Badge>
                {behavioral.mode !== "off" && (
                  <Badge tone="neutral">
                    Trust {behavioral.trust_score.toFixed(0)}%
                    {behavioral.calibrated && typeof behavioral.cusum_score === "number"
                      ? ` · Drift ${behavioral.cusum_score.toFixed(1)}`
                      : ""}
                    {` · ${behavioral.active_device}`}
                  </Badge>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="text-[12.5px] text-[var(--text-secondary)]">
                Sensitivity Mode (auto-locks on sustained mismatch)
              </div>
              <div className="flex gap-1.5">
                {(
                  [
                    ["off", "Off"],
                    ["balanced", "Balanced"],
                    ["strict", "Strict"],
                  ] as const
                ).map(([m, label]) => (
                  <Button
                    key={m}
                    size="sm"
                    variant={behavioral.mode === m ? "primary" : "secondary"}
                    onClick={() => handleSetBehavioralMode(m)}
                  >
                    {label}
                  </Button>
                ))}
              </div>
            </div>

            {behavioral.mode !== "off" && !behavioral.calibrated && (
              <div className="space-y-1.5">
                <div className="flex justify-between text-[11.5px] text-[var(--text-secondary)]">
                  <span>
                    Calibration Progress ({behavioral.active_device}): {behavioral.active_windows}/
                    {behavioral.target_windows} windows · {behavioral.sessions_count}/
                    {behavioral.target_sessions} sessions
                  </span>
                  <span>No auto-lock during learning</span>
                </div>
                <div className="h-1.5 w-full rounded-full bg-[var(--bg-canvas)] overflow-hidden">
                  <div
                    className="h-full bg-[var(--accent-primary)] transition-all duration-300"
                    style={{
                      width: `${Math.min(
                        100,
                        (behavioral.active_windows / Math.max(1, behavioral.target_windows)) * 100,
                      )}%`,
                    }}
                  />
                </div>
              </div>
            )}

            <div className="rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-2 text-[11.5px] text-[var(--text-secondary)]">
              Switched to a new mouse, changed DPI, or docked your laptop? Temporary low trust
              scores can trigger a step-up prompt until the baseline adapts. Use{" "}
              <strong className="text-[var(--text-primary)]">Reset &amp; Re-learn Profile</strong>{" "}
              below to recalibrate cleanly with zero lockout during learning.
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[var(--border-hairline)]">
              <span className="text-[11.5px] text-[var(--text-muted)]">
                Auto-separates mouse vs touchpad baselines cleanly.
              </span>
              {!confirmResetBehavior ? (
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    setResetBehaviorPwd("");
                    setConfirmResetBehavior(true);
                  }}
                >
                  Reset & Re-learn Profile
                </Button>
              ) : (
                <div className="flex flex-wrap items-center gap-2">
                  <TextInput
                    type="password"
                    className="w-48 font-secret text-[12px]"
                    value={resetBehaviorPwd}
                    onChange={(e) => setResetBehaviorPwd(e.target.value)}
                    placeholder="Confirm Master Password"
                  />
                  <Button
                    size="sm"
                    variant="danger"
                    disabled={!resetBehaviorPwd}
                    onClick={handleResetBehavioral}
                  >
                    Confirm Reset
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => {
                      setResetBehaviorPwd("");
                      setConfirmResetBehavior(false);
                    }}
                  >
                    Cancel
                  </Button>
                </div>
              )}
            </div>
          </div>
        )}

        {/* Master Password Rotation */}
        <form
          onSubmit={handleRotate}
          className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-3"
        >
          <div className="flex items-center gap-2 border-b border-[var(--border-hairline)] pb-3">
            <Key size={18} className="text-[var(--accent-primary)]" />
            <h3 className="text-[14px] font-semibold text-[var(--text-primary)]">
              Change Master Password (Two-Tier KEK Re-Wrap)
            </h3>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <FieldLabel htmlFor="rot-cur">Current Password</FieldLabel>
              <TextInput
                id="rot-cur"
                type="password"
                className="font-secret"
                value={curPwd}
                onChange={(e) => setCurPwd(e.target.value)}
              />
            </div>
            <div>
              <FieldLabel htmlFor="rot-new">New Password</FieldLabel>
              <TextInput
                id="rot-new"
                type="password"
                className="font-secret"
                value={newPwd}
                onChange={(e) => setNewPwd(e.target.value)}
              />
            </div>
            <div>
              <FieldLabel htmlFor="rot-conf">Confirm New</FieldLabel>
              <TextInput
                id="rot-conf"
                type="password"
                className="font-secret"
                value={confirmPwd}
                onChange={(e) => setConfirmPwd(e.target.value)}
              />
            </div>
          </div>
          <div className="flex justify-end">
            <Button type="submit" variant="secondary" disabled={!curPwd || !newPwd || !confirmPwd}>
              Rotate Master KEK
            </Button>
          </div>
        </form>

        {/* Hardware Security Key & Windows Hello Quick-Unlock */}
        <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] pb-3">
            <div className="flex items-center gap-2">
              <Fingerprint size={18} className="text-[var(--accent-primary)]" />
              <h3 className="text-[14px] font-semibold text-[var(--text-primary)]">
                Hardware Security Key (FIDO2) &amp; Windows Hello Unlock
              </h3>
            </div>
            <div className="flex items-center gap-1.5">
              <Badge tone={hwAvail.windows_hello ? "emerald" : "neutral"}>
                {hwAvail.windows_hello ? "Windows Hello Ready" : "Windows Hello Unavailable"}
              </Badge>
              <Badge tone={hwAvail.fido2 ? "emerald" : "neutral"}>
                {hwAvail.fido2 ? "FIDO2 WebAuthn Ready" : "FIDO2 Unavailable"}
              </Badge>
            </div>
          </div>

          <p className="text-[12px] text-[var(--text-secondary)]">
            Wrap an isolated copy of your Post-Quantum keyring under Windows Hello or a FIDO2 `hmac-secret` token
            (e.g., YubiKey) for quick workstation unlock without weakening your Master Password.
          </p>

          {hwSlots.length > 0 && (
            <div className="space-y-2">
              {hwSlots.map((slot) => (
                <div
                  key={slot.id}
                  className="rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3 space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      {slot.slot_kind === "windows_hello" ? (
                        <Fingerprint size={16} className="text-[var(--accent-primary)] shrink-0" />
                      ) : (
                        <Key size={16} className="text-[var(--accent-primary)] shrink-0" />
                      )}
                      <span className="text-[13px] font-medium text-[var(--text-primary)] truncate">
                        {slot.label}
                      </span>
                      <Badge tone="neutral">
                        {slot.slot_kind === "windows_hello" ? "Windows Hello" : "FIDO2 hmac-secret"}
                      </Badge>
                      {slot.bypass_totp && <Badge tone="warning">Bypasses 2FA</Badge>}
                    </div>
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() => {
                        setRevokeSlotId(revokeSlotId === slot.id ? null : slot.id);
                        setRevokePwd("");
                      }}
                    >
                      Revoke
                    </Button>
                  </div>
                  <div className="text-[11px] font-secret text-[var(--text-muted)]">
                    Created: {slot.created_at}
                    {slot.last_used_at ? ` · Last used: ${slot.last_used_at}` : ""}
                  </div>
                  {revokeSlotId === slot.id && (
                    <div className="flex flex-col sm:flex-row sm:items-end gap-2 pt-1 border-t border-[var(--border-hairline)]">
                      <div className="flex-1">
                        <FieldLabel htmlFor={`rev-hw-${slot.id}`}>
                          Verify Master Password to Revoke
                        </FieldLabel>
                        <TextInput
                          id={`rev-hw-${slot.id}`}
                          type="password"
                          className="font-secret"
                          value={revokePwd}
                          onChange={(e) => setRevokePwd(e.target.value)}
                          placeholder="Master password"
                        />
                      </div>
                      <Button
                        size="sm"
                        variant="danger"
                        disabled={!revokePwd}
                        onClick={() => handleRevokeHw(slot.id)}
                      >
                        Confirm Revoke
                      </Button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}

          <form onSubmit={handleEnrollHw} className="space-y-3 pt-2 border-t border-[var(--border-hairline)]">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <FieldLabel>Authenticator Type</FieldLabel>
                <div className="grid grid-cols-2 gap-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      setHwKind("windows_hello");
                      setHwLabel("Windows Hello (This PC)");
                    }}
                    className={`py-1.5 px-2 rounded-[6px] text-[12px] border cursor-pointer font-medium ${
                      hwKind === "windows_hello"
                        ? "bg-[var(--bg-selected)] border-emerald-500/35 text-[var(--accent-primary)]"
                        : "bg-[var(--bg-canvas)] border-[var(--border-hairline)] text-[var(--text-secondary)]"
                    }`}
                  >
                    Windows Hello
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setHwKind("fido2_hmac_secret");
                      setHwLabel("FIDO2 Security Key");
                    }}
                    className={`py-1.5 px-2 rounded-[6px] text-[12px] border cursor-pointer font-medium ${
                      hwKind === "fido2_hmac_secret"
                        ? "bg-[var(--bg-selected)] border-emerald-500/35 text-[var(--accent-primary)]"
                        : "bg-[var(--bg-canvas)] border-[var(--border-hairline)] text-[var(--text-secondary)]"
                    }`}
                  >
                    FIDO2 Key
                  </button>
                </div>
              </div>
              <div>
                <FieldLabel htmlFor="hw-label">Slot Label</FieldLabel>
                <TextInput
                  id="hw-label"
                  value={hwLabel}
                  onChange={(e) => setHwLabel(e.target.value)}
                  placeholder="e.g. YubiKey 5C NFC"
                />
              </div>
              <div>
                <FieldLabel htmlFor="hw-pwd">Verify Master Password</FieldLabel>
                <TextInput
                  id="hw-pwd"
                  type="password"
                  className="font-secret"
                  value={hwPwd}
                  onChange={(e) => setHwPwd(e.target.value)}
                  placeholder="Required to authorize"
                />
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <label className="flex items-center gap-2 text-[12px] text-[var(--text-secondary)] cursor-pointer">
                <input
                  type="checkbox"
                  checked={hwBypassTotp}
                  onChange={(e) => setHwBypassTotp(e.target.checked)}
                  className="accent-emerald-500 cursor-pointer"
                />
                Allow this hardware authenticator to bypass the 2FA TOTP prompt on unlock
              </label>
              <Button
                type="submit"
                variant="secondary"
                disabled={hwBusy || !hwLabel.trim() || !hwPwd}
              >
                {hwBusy
                  ? hwKind === "fido2_hmac_secret"
                    ? "Touch FIDO2 Key (Register & Seal)…"
                    : "Waiting for Windows Hello…"
                  : hwKind === "windows_hello"
                    ? "Enroll Windows Hello"
                    : "Enroll FIDO2 Security Key"}
              </Button>
            </div>
          </form>
        </div>

        {/* Shamir Emergency Paper & QR Recovery Kit (Doc 24) */}
        <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] pb-3">
            <div className="flex items-center gap-2">
              <Shield size={18} className="text-[var(--accent-primary)]" />
              <h3 className="text-[14px] font-semibold text-[var(--text-primary)]">
                Shamir Secret Sharing (M-of-N Emergency Recovery Kit)
              </h3>
            </div>
            <Badge tone={recoveryStatus?.configured ? "emerald" : "neutral"}>
              {recoveryStatus?.configured
                ? `Active Set ${recoveryStatus.set_id_hex} (${recoveryStatus.threshold}-of-${recoveryStatus.total_shares})`
                : "Not Configured"}
            </Badge>
          </div>
          <p className="text-[12px] text-[var(--text-secondary)]">
            Split a revocable recovery key into N printable QR/text shares requiring any M to reset a forgotten
            Master Password. Fewer than M shares reveal zero bits. Generating a new kit revokes all earlier kits.
          </p>

          <form onSubmit={handleGenerateShamir} className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
              <div>
                <FieldLabel htmlFor="sh-m">Threshold (M)</FieldLabel>
                <TextInput
                  id="sh-m"
                  type="number"
                  min={2}
                  max={16}
                  value={shamirM}
                  onChange={(e) => setShamirM(Math.max(2, Math.min(16, Number(e.target.value))))}
                />
              </div>
              <div>
                <FieldLabel htmlFor="sh-n">Total Shares (N)</FieldLabel>
                <TextInput
                  id="sh-n"
                  type="number"
                  min={2}
                  max={16}
                  value={shamirN}
                  onChange={(e) => setShamirN(Math.max(2, Math.min(16, Number(e.target.value))))}
                />
              </div>
              <div className="sm:col-span-2">
                <FieldLabel htmlFor="sh-pwd">Verify Master Password</FieldLabel>
                <TextInput
                  id="sh-pwd"
                  type="password"
                  className="font-secret"
                  value={shamirPwd}
                  onChange={(e) => setShamirPwd(e.target.value)}
                  placeholder="Required to authorize"
                />
              </div>
            </div>
            <div className="flex flex-wrap items-end gap-2">
              <div className="flex-1 min-w-[220px]">
                <FieldLabel htmlFor="sh-pdf">Optional Printable QR PDF Output</FieldLabel>
                <div className="flex gap-1.5">
                  <TextInput
                    id="sh-pdf"
                    value={shamirPdfPath}
                    onChange={(e) => setShamirPdfPath(e.target.value)}
                    placeholder="Choose PDF path to export scannable A4 recovery sheets"
                    className="flex-1 min-w-0"
                  />
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={async () => {
                      const dest = await saveDialog({
                        defaultPath: "NullKey_Shamir_Recovery_Kit.pdf",
                      });
                      if (dest) setShamirPdfPath(dest);
                    }}
                  >
                    <FolderOpen size={14} />
                  </Button>
                </div>
              </div>
              <Button
                type="submit"
                variant="primary"
                disabled={!shamirPwd || shamirM < 2 || shamirM > shamirN}
              >
                {recoveryStatus?.configured ? "Regenerate & Revoke Old Kit" : "Generate Recovery Kit"}
              </Button>
            </div>
          </form>

          {shamirGenerated && (
            <div className="rounded-[6px] border border-emerald-500/30 bg-[var(--bg-canvas)] p-3.5 space-y-2">
              <div className="text-[12px] font-semibold text-[var(--accent-primary)]">
                Set {shamirGenerated.set_id_hex} — Any {shamirGenerated.threshold} of{" "}
                {shamirGenerated.total_shares} Required (Store separately)
              </div>
              <div className="space-y-1.5 max-h-[220px] overflow-y-auto">
                {shamirGenerated.shares.map((sh, idx) => (
                  <div
                    key={idx}
                    className="flex items-center gap-2 rounded-[5px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] px-2.5 py-1.5"
                  >
                    <span className="text-[11px] font-semibold text-[var(--text-muted)] shrink-0">
                      #{idx + 1}
                    </span>
                    <code className="flex-1 font-secret text-[11px] text-[var(--text-primary)] break-all selectable">
                      {sh}
                    </code>
                    <Button
                      size="sm"
                      variant="secondary"
                      type="button"
                      onClick={async () => {
                        try {
                          await callIpc("security_copy_secret", {
                            secret: sh,
                            label: "Shamir Recovery Share",
                          });
                          setShamirCopiedIdx(idx);
                          setTimeout(() => setShamirCopiedIdx(null), 1500);
                        } catch (e2) {
                          setErr(parseIpcError(e2).message);
                        }
                      }}
                    >
                      {shamirCopiedIdx === idx ? <Check size={13} /> : <Copy size={13} />}
                    </Button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {recoveryStatus?.configured && (
            <form
              onSubmit={handleRevokeShamir}
              className="pt-2 border-t border-[var(--border-hairline)] flex flex-col sm:flex-row sm:items-end gap-2"
            >
              <div className="flex-1">
                <FieldLabel htmlFor="sh-rev">Verify Master Password to Revoke Active Kit</FieldLabel>
                <TextInput
                  id="sh-rev"
                  type="password"
                  className="font-secret"
                  value={shamirRevokePwd}
                  onChange={(e) => setShamirRevokePwd(e.target.value)}
                  placeholder="Enter master password"
                />
              </div>
              <Button type="submit" variant="danger" disabled={!shamirRevokePwd}>
                Revoke Recovery Kit
              </Button>
            </form>
          )}
        </div>

        {/* Vault Profiles Management (Doc 26) */}
        {profilesData && (
          <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] pb-3">
              <div className="flex items-center gap-2">
                <Database size={18} className="text-[var(--accent-primary)]" />
                <h3 className="text-[14px] font-semibold text-[var(--text-primary)]">
                  Multi-Profile Vault Registry
                </h3>
              </div>
              <Badge tone="emerald">{profilesData.profiles.length} Profiles</Badge>
            </div>

            <div className="space-y-2">
              {profilesData.profiles.map((p) => (
                <div
                  key={p.id}
                  className="rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3 space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <span
                        className={`w-2.5 h-2.5 rounded-full shrink-0 ${
                          PROFILE_DOT_COLORS[p.color] ?? "bg-emerald-400"
                        }`}
                      />
                      <span className="text-[13px] font-semibold text-[var(--text-primary)] truncate">
                        {p.name}
                      </span>
                      {p.active && <Badge tone="emerald">Active</Badge>}
                      {!p.dir_accessible && <Badge tone="warning">Drive Offline</Badge>}
                      {p.dir_accessible && !p.initialized && <Badge tone="neutral">Uninitialized</Badge>}
                    </div>
                    <div className="flex items-center gap-1.5">
                      {!p.active && p.dir_accessible && (
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() =>
                            callIpc<ProfilesListResponse>("profiles_switch", { profileId: p.id })
                              .then((next) => {
                                setProfilesData(next);
                                onProfilesChanged?.(next);
                              })
                              .catch((e2) => setErr(parseIpcError(e2).message))
                          }
                        >
                          Switch &amp; Lock Current
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => {
                          setRenameId(renameId === p.id ? null : p.id);
                          setRenameName(p.name);
                          setRenameColor(p.color);
                        }}
                      >
                        Rename
                      </Button>
                      {profilesData.profiles.length > 1 && (
                        <Button
                          size="sm"
                          variant="danger"
                          onClick={() => {
                            setDelProfId(delProfId === p.id ? null : p.id);
                            setDelProfMode("unlink");
                            setDelProfPwd("");
                          }}
                        >
                          Remove
                        </Button>
                      )}
                    </div>
                  </div>
                  <div className="text-[11px] font-secret text-[var(--text-muted)] break-all selectable">
                    {p.base_dir}
                  </div>

                  {renameId === p.id && (
                    <form
                      onSubmit={handleRenameProfile}
                      className="flex flex-wrap items-end gap-2 pt-2 border-t border-[var(--border-hairline)]"
                    >
                      <div className="flex-1 min-w-[160px]">
                        <FieldLabel>New Name</FieldLabel>
                        <TextInput
                          value={renameName}
                          onChange={(e) => setRenameName(e.target.value)}
                        />
                      </div>
                      <div className="flex items-center gap-1.5 pb-1.5">
                        {["emerald", "sky", "amber", "rose", "violet"].map((c) => (
                          <button
                            key={c}
                            type="button"
                            onClick={() => setRenameColor(c)}
                            className={`w-4 h-4 rounded-full ${PROFILE_DOT_COLORS[c]} cursor-pointer ${
                              renameColor === c ? "ring-2 ring-white" : ""
                            }`}
                          />
                        ))}
                      </div>
                      <Button size="sm" variant="primary" type="submit" disabled={!renameName.trim()}>
                        Save
                      </Button>
                    </form>
                  )}

                  {delProfId === p.id && (
                    <form
                      onSubmit={handleDeleteProfile}
                      className="space-y-2 pt-2 border-t border-[var(--border-hairline)]"
                    >
                      <div className="flex flex-wrap gap-3 text-[12px] text-[var(--text-secondary)]">
                        <label className="flex items-center gap-1.5 cursor-pointer">
                          <input
                            type="radio"
                            checked={delProfMode === "unlink"}
                            onChange={() => setDelProfMode("unlink")}
                          />
                          Unlink only (keep vault folder safe on disk)
                        </label>
                        <label className="flex items-center gap-1.5 cursor-pointer text-[var(--danger)]">
                          <input
                            type="radio"
                            checked={delProfMode === "delete_files"}
                            onChange={() => setDelProfMode("delete_files")}
                          />
                          Delete vault files permanently
                        </label>
                      </div>
                      <div className="flex flex-wrap items-end gap-2">
                        {p.initialized && (
                          <div className="flex-1 min-w-[180px]">
                            <FieldLabel>Target Profile Master Password</FieldLabel>
                            <TextInput
                              type="password"
                              className="font-secret"
                              value={delProfPwd}
                              onChange={(e) => setDelProfPwd(e.target.value)}
                              placeholder="Required to confirm removal"
                            />
                          </div>
                        )}
                        <Button
                          size="sm"
                          variant="danger"
                          type="submit"
                          disabled={p.initialized && !delProfPwd}
                        >
                          Confirm Remove
                        </Button>
                      </div>
                    </form>
                  )}
                </div>
              ))}
            </div>

            <form
              onSubmit={handleCreateProfileInSettings}
              className="pt-3 border-t border-[var(--border-hairline)] space-y-2"
            >
              <div className="text-[12.5px] font-semibold text-[var(--text-primary)]">
                Add New Isolated Vault Profile
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <TextInput
                  value={newProfName}
                  onChange={(e) => setNewProfName(e.target.value)}
                  placeholder="Profile name (e.g. Work)"
                />
                <div className="flex gap-1.5 sm:col-span-2">
                  <TextInput
                    value={newProfDir}
                    onChange={(e) => setNewProfDir(e.target.value)}
                    placeholder="Optional folder (C: / D:)"
                    className="flex-1 min-w-0"
                  />
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={async () => {
                      const d = await openDialog({ directory: true, multiple: false });
                      if (typeof d === "string") setNewProfDir(d);
                    }}
                  >
                    <FolderOpen size={14} />
                  </Button>
                  <select
                    value={newProfColor}
                    onChange={(e) => setNewProfColor(e.target.value)}
                    className="rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-2 text-[12px] text-[var(--text-primary)]"
                  >
                    <option value="emerald">Emerald</option>
                    <option value="sky">Sky</option>
                    <option value="amber">Amber</option>
                    <option value="rose">Rose</option>
                    <option value="violet">Violet</option>
                  </select>
                  <Button type="submit" variant="secondary" disabled={!newProfName.trim()}>
                    Create Profile
                  </Button>
                </div>
              </div>
            </form>
          </div>
        )}

        {/* Duress Password & Decoy Vault */}
        <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-3">
          <div className="flex items-center justify-between gap-2 border-b border-[var(--border-hairline)] pb-3">
            <div className="flex items-center gap-2">
              <Key size={18} className="text-[var(--accent-primary)]" />
              <h3 className="text-[14px] font-semibold text-[var(--text-primary)]">
                Duress Password & Decoy Vault
              </h3>
            </div>
            <Badge tone={duressConfigured ? "emerald" : "neutral"}>
              {duressConfigured ? "Configured" : "Not Configured"}
            </Badge>
          </div>
          <p className="text-[12px] text-[var(--text-secondary)]">
            Configure an alternate unlock password that opens a cryptographically separate decoy vault (`decoy.db`)
            without exposing real credentials or cloud sync access under coercion.
          </p>

          {!duressConfigured ? (
            <form onSubmit={handleConfigureDuress} className="space-y-3">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <FieldLabel htmlFor="dur-cur">Current Master Password</FieldLabel>
                  <TextInput
                    id="dur-cur"
                    type="password"
                    className="font-secret"
                    value={duressCurPwd}
                    onChange={(e) => setDuressCurPwd(e.target.value)}
                  />
                </div>
                <div>
                  <FieldLabel htmlFor="dur-new">Duress Password (8+ chars)</FieldLabel>
                  <TextInput
                    id="dur-new"
                    type="password"
                    className="font-secret"
                    value={duressNewPwd}
                    onChange={(e) => setDuressNewPwd(e.target.value)}
                  />
                </div>
                <div>
                  <FieldLabel htmlFor="dur-conf">Confirm Duress Password</FieldLabel>
                  <TextInput
                    id="dur-conf"
                    type="password"
                    className="font-secret"
                    value={duressConfPwd}
                    onChange={(e) => setDuressConfPwd(e.target.value)}
                  />
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <label className="flex items-center gap-2 text-[12px] text-[var(--text-secondary)] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={duressSeed}
                    onChange={(e) => setDuressSeed(e.target.checked)}
                    className="accent-emerald-500 cursor-pointer"
                  />
                  Seed decoy vault with realistic sample logins &amp; notes
                </label>
                <Button
                  type="submit"
                  variant="secondary"
                  disabled={!duressCurPwd || !duressNewPwd || !duressConfPwd}
                >
                  Enable Duress Vault
                </Button>
              </div>
            </form>
          ) : (
            <form onSubmit={handleDisableDuress} className="flex flex-col sm:flex-row sm:items-end gap-3">
              <div className="flex-1">
                <FieldLabel htmlFor="dur-dis">Verify Real Master Password to Wipe &amp; Disable</FieldLabel>
                <TextInput
                  id="dur-dis"
                  type="password"
                  className="font-secret"
                  value={duressDisablePwd}
                  onChange={(e) => setDuressDisablePwd(e.target.value)}
                  placeholder="Enter real master password"
                />
              </div>
              <Button type="submit" variant="danger" disabled={!duressDisablePwd}>
                Disable & Wipe Decoy Vault
              </Button>
            </form>
          )}
        </div>

        {/* Tamper-Evident Security Audit Log */}
        {auditData && (
          <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] pb-3">
              <div className="flex items-center gap-2">
                <Shield size={18} className="text-[var(--accent-primary)]" />
                <h3 className="text-[14px] font-semibold text-[var(--text-primary)]">
                  Tamper-Evident Security Audit Log
                </h3>
              </div>
              <div className="flex items-center gap-2">
                <Badge tone={auditData.report.tamper_detected ? "danger" : "emerald"}>
                  {auditData.report.tamper_detected
                    ? `Tamper Detected (#${auditData.report.broken_at_seq ?? "?"})`
                    : `Chain Verified (${auditData.report.total_events})`}
                </Badge>
                {auditData.report.unseen_alert_count > 0 && (
                  <Badge tone="warning">{auditData.report.unseen_alert_count} Unseen Alerts</Badge>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="inline-flex rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-0.5 gap-1">
                <button
                  type="button"
                  onClick={() => {
                    setAlertsOnly(false);
                    loadAudit(false);
                  }}
                  className={`px-2.5 py-1 rounded-[5px] text-[11.5px] cursor-pointer ${
                    !alertsOnly
                      ? "bg-[var(--bg-selected)] text-[var(--accent-primary)] font-medium"
                      : "text-[var(--text-secondary)]"
                  }`}
                >
                  All Events
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAlertsOnly(true);
                    loadAudit(true);
                  }}
                  className={`px-2.5 py-1 rounded-[5px] text-[11.5px] cursor-pointer ${
                    alertsOnly
                      ? "bg-[var(--bg-selected)] text-[var(--accent-primary)] font-medium"
                      : "text-[var(--text-secondary)]"
                  }`}
                >
                  Alerts Only
                </button>
              </div>
              {auditData.report.unseen_alert_count > 0 && (
                <Button size="sm" variant="secondary" onClick={handleAckAudit}>
                  Acknowledge Alerts
                </Button>
              )}
            </div>

            <div className="max-h-[260px] overflow-y-auto rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] divide-y divide-[var(--border-hairline)]">
              {auditData.events.length === 0 ? (
                <div className="p-4 text-center text-[12px] text-[var(--text-muted)]">
                  No audit events match the current filter.
                </div>
              ) : (
                auditData.events.map((ev) => (
                  <div
                    key={ev.seq}
                    className="px-3 py-2 flex flex-col sm:flex-row sm:items-center justify-between gap-1.5 text-[12px]"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-secret text-[11px] text-[var(--text-muted)]">#{ev.seq}</span>
                        <Badge
                          tone={
                            ev.severity === "critical"
                              ? "danger"
                              : ev.severity === "warn"
                                ? "warning"
                                : "neutral"
                          }
                        >
                          {ev.event_type}
                        </Badge>
                        {ev.sealed && <Badge tone="emerald">HMAC Sealed</Badge>}
                      </div>
                      <div className="text-[var(--text-primary)] break-words">{ev.detail}</div>
                    </div>
                    <div className="font-secret text-[11px] text-[var(--text-muted)] shrink-0">
                      {ev.timestamp_utc}
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        )}

        {/* PQC Identity & Local DB Diagnostics */}
        {overview && (
          <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-3">
            <div className="flex items-center justify-between border-b border-[var(--border-hairline)] pb-3">
              <div className="flex items-center gap-2">
                <Shield size={18} className="text-[var(--accent-primary)]" />
                <h3 className="text-[14px] font-semibold text-[var(--text-primary)]">
                  Vault Key Identity & Storage
                </h3>
              </div>
              <Button size="sm" variant="secondary" onClick={handleBackup}>
                <Database size={14} />
                Create Local DB Backup
              </Button>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[12px]">
              <Badge tone="neutral">Passwords: {overview.total_passwords}</Badge>
              <Badge tone="neutral">Notes: {overview.total_notes}</Badge>
              <Badge tone="neutral">Codes: {overview.backup_codes_available}</Badge>
              <Badge tone="emerald">Schema v{overview.schema_version}</Badge>
            </div>
            <div className="text-[11.5px] text-[var(--text-secondary)]">
              PQ Fingerprint:{" "}
              <code className="font-secret text-[var(--text-primary)] selectable">
                {overview.pq_fingerprint}
              </code>
            </div>
            <div className="text-[11px] text-[var(--text-muted)] font-secret selectable">
              Vault DB: {overview.db_path} ({(overview.db_size_bytes / 1024).toFixed(1)} KB)
            </div>
          </div>
        )}

        {/* Local Diagnostics & Crash Reports */}
        <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] pb-3">
            <div className="flex items-center gap-2">
              <Bug size={18} className="text-[var(--accent-primary)]" />
              <div>
                <h3 className="text-[14px] font-semibold text-[var(--text-primary)]">
                  Diagnostics &amp; Crash Reports
                </h3>
                <div className="text-[11.5px] text-[var(--text-secondary)]">
                  Local sanitized reports for Rust panics &amp; UI errors — never includes secrets or keys.
                </div>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Badge tone={crashReports.length > 0 ? "warning" : "emerald"}>
                {crashReports.length} {crashReports.length === 1 ? "Report" : "Reports"}
              </Badge>
              <Button
                size="sm"
                variant="secondary"
                disabled={crashBusy}
                onClick={handleRefreshCrashReports}
              >
                <ArrowsClockwise size={13} />
                Refresh
              </Button>
              {crashReports.length > 0 && (
                <Button
                  size="sm"
                  variant="danger"
                  disabled={crashBusy}
                  onClick={handleClearCrashReports}
                >
                  <Trash size={13} />
                  Clear All
                </Button>
              )}
            </div>
          </div>

          {crashDir && (
            <div className="text-[11px] font-secret text-[var(--text-muted)] break-all selectable">
              Folder: {crashDir}
            </div>
          )}

          {crashReports.length === 0 ? (
            <div className="rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-5 text-center text-[12px] text-[var(--text-muted)]">
              No crashes recorded. Runtime panics and uncaught frontend errors will appear here automatically.
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
              <div className="max-h-[260px] overflow-y-auto rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] divide-y divide-[var(--border-hairline)]">
                {crashReports.map((rep) => {
                  const selected = rep.id === selectedCrashId;
                  return (
                    <button
                      key={rep.id}
                      type="button"
                      onClick={() => setSelectedCrashId(rep.id)}
                      className={`w-full text-left px-3 py-2.5 cursor-pointer transition-colors ${
                        selected
                          ? "bg-[var(--bg-selected)] text-[var(--text-primary)]"
                          : "hover:bg-[var(--bg-hover)] text-[var(--text-secondary)]"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <Badge tone={rep.source === "rust_panic" ? "danger" : "warning"}>
                          {rep.source}
                        </Badge>
                        <span className="font-secret text-[10.5px] text-[var(--text-muted)]">
                          #{rep.id.slice(0, 6)}
                        </span>
                      </div>
                      <div className="mt-1 text-[12px] text-[var(--text-primary)] truncate">
                        {rep.message}
                      </div>
                      <div className="mt-0.5 text-[10.5px] font-secret text-[var(--text-muted)] truncate">
                        {rep.timestamp_utc}
                      </div>
                    </button>
                  );
                })}
              </div>

              {(() => {
                const active =
                  crashReports.find((r) => r.id === selectedCrashId) ?? crashReports[0];
                if (!active) return null;
                return (
                  <div className="lg:col-span-2 rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3.5 space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 flex-wrap">
                        <Badge tone={active.source === "rust_panic" ? "danger" : "warning"}>
                          {active.source}
                        </Badge>
                        <span className="font-secret text-[11px] text-[var(--text-muted)]">
                          v{active.app_version} · {active.os}
                        </span>
                      </div>
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => handleCopyCrashReport(active)}
                      >
                        <Copy size={13} />
                        Copy Report
                      </Button>
                    </div>
                    <div className="text-[11.5px] font-secret text-[var(--text-secondary)] break-all selectable">
                      Location: {active.location || "unknown"}
                    </div>
                    <div className="text-[12.5px] text-[var(--text-primary)] break-words selectable">
                      {active.message}
                    </div>
                    {active.details && (
                      <pre className="max-h-[160px] overflow-auto rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-2.5 font-secret text-[11px] text-[var(--text-secondary)] whitespace-pre-wrap break-words selectable">
                        {active.details}
                      </pre>
                    )}
                  </div>
                );
              })()}
            </div>
          )}
        </div>

        <UpdatePanel />
      </div>
    </div>
  );
};
