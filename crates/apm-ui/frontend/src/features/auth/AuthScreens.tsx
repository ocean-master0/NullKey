import React, { useEffect, useRef, useState } from "react";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import { CaretDown, Eye, EyeSlash, Fingerprint, FolderOpen, Key, Plus, Shield, WarningCircle } from "@phosphor-icons/react";
import { AppLogo } from "../../components/AppLogo";
import { Button, FieldLabel, TextInput, Badge } from "../../components/UiPrimitives";
import { KeystrokeCadenceTracker } from "../../lib/behavioralCollector";
import {
  callIpc,
  parseIpcError,
  type AuthStatus,
  type HardwareSlotSummary,
  type ProfilesListResponse,
  type UnlockResult,
} from "../../lib/ipc";

const PROFILE_DOT_COLORS: Record<string, string> = {
  emerald: "bg-emerald-400",
  sky: "bg-sky-400",
  amber: "bg-amber-400",
  rose: "bg-rose-400",
  violet: "bg-violet-400",
};

interface AuthScreensProps {
  status: AuthStatus;
  profiles?: ProfilesListResponse | null;
  onProfilesChanged?: (next: ProfilesListResponse) => void;
  onAuthenticated: () => void;
}

export const AuthScreens: React.FC<AuthScreensProps> = ({
  status,
  profiles,
  onProfilesChanged,
  onAuthenticated,
}) => {
  const [masterPwd, setMasterPwd] = useState("");
  const [confirmPwd, setConfirmPwd] = useState("");
  const [showPwd, setShowPwd] = useState(false);
  const [totpStep, setTotpStep] = useState(status.twofa_required);
  const [totpCode, setTotpCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [backoffSecs, setBackoffSecs] = useState(0);
  const [busy, setBusy] = useState(false);
  const [strengthScore, setStrengthScore] = useState<{ strength: number; label: string } | null>(
    null,
  );
  const [hwSlots, setHwSlots] = useState<HardwareSlotSummary[]>([]);
  const [hwBusyId, setHwBusyId] = useState<string | null>(null);

  const [recoveryOpen, setRecoveryOpen] = useState(false);
  const [shareInputs, setShareInputs] = useState<string[]>(["", ""]);
  const [recNewPwd, setRecNewPwd] = useState("");
  const [recConfPwd, setRecConfPwd] = useState("");

  const [profileMenuOpen, setProfileMenuOpen] = useState(false);
  const [createProfOpen, setCreateProfOpen] = useState(false);
  const [importProfMode, setImportProfMode] = useState(false);
  const [newProfName, setNewProfName] = useState("");
  const [newProfColor, setNewProfColor] = useState("sky");
  const [newProfDir, setNewProfDir] = useState("");

  const cadenceRef = useRef<KeystrokeCadenceTracker>(new KeystrokeCadenceTracker());
  const busyRef = useRef(false);

  const activeProfile =
    profiles?.profiles.find((p) => p.id === profiles.active_profile_id) ??
    profiles?.profiles[0] ??
    null;

  // Reset per-profile sensitive inputs, backoff timer, and recovery drawer on profile switch (`BUG-066`).
  useEffect(() => {
    setMasterPwd("");
    setConfirmPwd("");
    setShowPwd(false);
    setTotpStep(status.twofa_required);
    setTotpCode("");
    setError(null);
    setBackoffSecs(0);
    setRecoveryOpen(false);
    setShareInputs(["", ""]);
    setRecNewPwd("");
    setRecConfPwd("");
    setStrengthScore(null);
    setHwSlots([]);
    cadenceRef.current.reset();
  }, [activeProfile?.id]);

  useEffect(() => {
    setTotpStep(status.twofa_required);
  }, [status.twofa_required]);

  useEffect(() => {
    if (!status.initialized || !status.has_hardware_unlock || status.twofa_required) {
      setHwSlots([]);
      return;
    }
    let cancelled = false;
    callIpc<HardwareSlotSummary[]>("hw_login_slots")
      .then((slots) => {
        if (!cancelled) setHwSlots(slots);
      })
      .catch(() => {
        if (!cancelled) setHwSlots([]);
      });
    return () => {
      cancelled = true;
    };
  }, [activeProfile?.id, status.initialized, status.has_hardware_unlock, status.twofa_required]);

  useEffect(() => {
    if (backoffSecs <= 0) return;
    const t = setTimeout(() => setBackoffSecs((s) => Math.max(0, s - 1)), 1000);
    return () => clearTimeout(t);
  }, [backoffSecs]);

  useEffect(() => {
    if (status.initialized || !masterPwd) {
      setStrengthScore(null);
      return;
    }
    let cancelled = false;
    const timer = setTimeout(() => {
      callIpc<{ strength: number; label: string }>("generator_score", { password: masterPwd })
        .then((res) => {
          if (!cancelled) setStrengthScore(res);
        })
        .catch(() => {});
    }, 80);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [masterPwd, status.initialized]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busyRef.current) return;
    setError(null);
    if (masterPwd !== confirmPwd) {
      setError("Master passwords do not match.");
      return;
    }
    busyRef.current = true;
    setBusy(true);
    try {
      await callIpc("auth_create_vault", { masterPassword: masterPwd });
      setMasterPwd("");
      setConfirmPwd("");
      onAuthenticated();
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  };

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (backoffSecs > 0 || busyRef.current) return;
    setError(null);
    busyRef.current = true;
    setBusy(true);
    const unlockCadence = cadenceRef.current.summarizeAndReset();
    try {
      const res = await callIpc<UnlockResult>("auth_unlock", {
        masterPassword: masterPwd,
        unlockCadence,
      });
      setMasterPwd("");
      if (res.status === "totp_required") {
        setTotpStep(true);
      } else {
        onAuthenticated();
      }
    } catch (err) {
      const parsed = parseIpcError(err);
      setError(parsed.message);
      if (parsed.backoff_seconds && parsed.backoff_seconds > 0) {
        setBackoffSecs(parsed.backoff_seconds);
      }
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  };

  const handleTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busyRef.current) return;
    setError(null);
    busyRef.current = true;
    setBusy(true);
    try {
      await callIpc("auth_verify_totp", { code: totpCode.trim() });
      setTotpCode("");
      onAuthenticated();
    } catch (err) {
      const parsed = parseIpcError(err);
      setError(parsed.message);
      if (parsed.backoff_seconds && parsed.backoff_seconds > 0) {
        setBackoffSecs(parsed.backoff_seconds);
      }
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  };

  const handleHwUnlock = async (slotId: string) => {
    if (backoffSecs > 0 || busy || hwBusyId) return;
    setError(null);
    setHwBusyId(slotId);
    try {
      const res = await callIpc<UnlockResult>("hw_unlock", { slotId });
      setMasterPwd("");
      if (res.status === "totp_required") {
        setTotpStep(true);
      } else {
        onAuthenticated();
      }
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      setHwBusyId(null);
    }
  };

  const handleShamirRecover = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (recNewPwd !== recConfPwd) {
      setError("New Master Passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      await callIpc<UnlockResult>("recovery_unlock_with_shares", {
        shares: shareInputs.filter((s) => s.trim().length > 0),
        newMasterPassword: recNewPwd,
      });
      setShareInputs(["", ""]);
      setRecNewPwd("");
      setRecConfPwd("");
      setRecoveryOpen(false);
      onAuthenticated();
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleSwitchProfile = async (profileId: string) => {
    if (busyRef.current) return;
    busyRef.current = true;
    setError(null);
    setProfileMenuOpen(false);
    try {
      const next = await callIpc<ProfilesListResponse>("profiles_switch", { profileId });
      onProfilesChanged?.(next);
      onAuthenticated();
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      busyRef.current = false;
    }
  };

  const pickProfileFolder = async () => {
    const picked = await openDialog({ directory: true, multiple: false });
    if (typeof picked === "string") setNewProfDir(picked);
  };

  const handleCreateOrImportProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const next = importProfMode
        ? await callIpc<ProfilesListResponse>("profiles_import_existing", {
            name: newProfName.trim(),
            color: newProfColor,
            existingDir: newProfDir.trim(),
            switchImmediately: true,
          })
        : await callIpc<ProfilesListResponse>("profiles_create", {
            name: newProfName.trim(),
            color: newProfColor,
            customDir: newProfDir.trim() || null,
            switchImmediately: true,
          });
      onProfilesChanged?.(next);
      setCreateProfOpen(false);
      setNewProfName("");
      setNewProfDir("");
      onAuthenticated();
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="h-screen w-screen flex items-center justify-center bg-[var(--bg-canvas)] p-6 overflow-y-auto">
      <div className="w-full max-w-[460px] rounded-[12px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-6 space-y-4">
        {activeProfile && (
          <div className="relative pb-3 border-b border-[var(--border-hairline)]">
            <button
              type="button"
              onClick={() => setProfileMenuOpen((v) => !v)}
              className="w-full flex items-center justify-between gap-2 rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-1.5 text-[12px] hover:bg-[var(--bg-hover)] cursor-pointer"
            >
              <span className="flex items-center gap-2 min-w-0">
                <span
                  className={`w-2 h-2 rounded-full shrink-0 ${
                    PROFILE_DOT_COLORS[activeProfile.color] ?? "bg-emerald-400"
                  }`}
                />
                <span className="font-semibold text-[var(--text-primary)] truncate">
                  {activeProfile.name}
                </span>
                <span className="text-[11px] font-secret text-[var(--text-muted)] truncate">
                  {activeProfile.base_dir}
                </span>
              </span>
              <CaretDown size={14} className="text-[var(--text-muted)] shrink-0" />
            </button>

            {profileMenuOpen && (
              <div className="mt-1.5 rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-elevated)] p-2 space-y-1 shadow-xl">
                {profiles?.profiles.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    disabled={!p.dir_accessible}
                    onClick={() => handleSwitchProfile(p.id)}
                    className={`w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-[6px] text-[12px] ${
                      p.active
                        ? "bg-[var(--bg-selected)] text-[var(--accent-primary)] font-medium"
                        : p.dir_accessible
                          ? "text-[var(--text-primary)] hover:bg-[var(--bg-hover)] cursor-pointer"
                          : "text-[var(--text-muted)] opacity-60 cursor-not-allowed"
                    }`}
                  >
                    <span className="flex items-center gap-2 min-w-0">
                      <span
                        className={`w-2 h-2 rounded-full shrink-0 ${
                          PROFILE_DOT_COLORS[p.color] ?? "bg-emerald-400"
                        }`}
                      />
                      <span className="truncate">{p.name}</span>
                    </span>
                    <Badge tone={!p.dir_accessible ? "warning" : p.initialized ? "emerald" : "neutral"}>
                      {!p.dir_accessible ? "Drive Offline" : p.initialized ? "Vault Ready" : "New Setup"}
                    </Badge>
                  </button>
                ))}
                <div className="pt-1.5 mt-1 border-t border-[var(--border-hairline)] flex gap-1.5">
                  <Button
                    size="sm"
                    variant="secondary"
                    className="flex-1"
                    type="button"
                    onClick={() => {
                      setProfileMenuOpen(false);
                      setImportProfMode(false);
                      setCreateProfOpen(true);
                    }}
                  >
                    <Plus size={13} />
                    New Profile
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="flex-1"
                    type="button"
                    onClick={() => {
                      setProfileMenuOpen(false);
                      setImportProfMode(true);
                      setCreateProfOpen(true);
                    }}
                  >
                    <FolderOpen size={13} />
                    Open Existing…
                  </Button>
                </div>
              </div>
            )}
          </div>
        )}

        {createProfOpen && (
          <form
            onSubmit={handleCreateOrImportProfile}
            className="rounded-[8px] border border-emerald-500/30 bg-[var(--bg-canvas)] p-3.5 space-y-3"
          >
            <div className="text-[13px] font-semibold text-[var(--text-primary)]">
              {importProfMode ? "Mount Existing Vault Folder" : "Create New Isolated Profile"}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <div>
                <FieldLabel htmlFor="prof-name">Profile Name</FieldLabel>
                <TextInput
                  id="prof-name"
                  value={newProfName}
                  onChange={(e) => setNewProfName(e.target.value)}
                  placeholder="e.g. Work Vault"
                />
              </div>
              <div>
                <FieldLabel>Badge Color</FieldLabel>
                <div className="flex items-center gap-2 pt-1.5">
                  {["emerald", "sky", "amber", "rose", "violet"].map((c) => (
                    <button
                      key={c}
                      type="button"
                      onClick={() => setNewProfColor(c)}
                      className={`w-5 h-5 rounded-full ${PROFILE_DOT_COLORS[c]} cursor-pointer ${
                        newProfColor === c ? "ring-2 ring-white ring-offset-2 ring-offset-[var(--bg-canvas)]" : ""
                      }`}
                    />
                  ))}
                </div>
              </div>
            </div>
            <div>
              <FieldLabel htmlFor="prof-dir">
                {importProfMode ? "Existing Vault Folder (contains data/passwords.db)" : "Folder Location (Optional: C: / D:)"}
              </FieldLabel>
              <div className="flex gap-1.5">
                <TextInput
                  id="prof-dir"
                  value={newProfDir}
                  onChange={(e) => setNewProfDir(e.target.value)}
                  placeholder={importProfMode ? "D:\\OldNullKeyVault" : "Defaults to AppData/NullKey/profiles/..."}
                  className="flex-1 min-w-0"
                />
                <Button type="button" variant="secondary" onClick={pickProfileFolder}>
                  <FolderOpen size={14} />
                </Button>
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" size="sm" onClick={() => setCreateProfOpen(false)}>
                Cancel
              </Button>
              <Button
                type="submit"
                variant="primary"
                size="sm"
                disabled={busy || !newProfName.trim() || (importProfMode && !newProfDir.trim())}
              >
                {importProfMode ? "Mount Profile" : "Create & Switch"}
              </Button>
            </div>
          </form>
        )}

        <div className="flex items-center gap-3">
          <AppLogo size={46} />
          <div>
            <h1 className="text-[17px] font-semibold text-[var(--text-primary)] tracking-tight">
              {totpStep
                ? "Two-Factor Verification"
                : status.initialized
                  ? "Unlock NullKey"
                  : "Initialize NullKey"}
            </h1>
            <p className="text-[13px] text-[var(--text-secondary)]">
              ML-KEM-1024 + XChaCha20-Poly1305 · Argon2id KEK
            </p>
          </div>
        </div>

        {status.needs_v1_migration && !totpStep && (
          <div className="mb-4 rounded-[8px] border border-sky-500/25 bg-sky-500/10 px-3 py-2.5 text-[12px] text-[var(--info)]">
            Python V1 vault detected. Unlocking with your V1 Master Password will automatically back
            up and upgrade all credentials cleanly to V2 Post-Quantum encryption.
          </div>
        )}

        {error && (
          <div className="mb-4 flex items-start gap-2 rounded-[8px] border border-red-500/25 bg-red-500/10 px-3 py-2.5 text-[12px] text-[var(--danger)]">
            <WarningCircle size={16} className="shrink-0 mt-0.5" />
            <span>
              {error}
              {backoffSecs > 0 ? ` · Retry in ${backoffSecs}s` : ""}
            </span>
          </div>
        )}

        {totpStep ? (
          <form onSubmit={handleTotp} className="space-y-4">
            <div>
              <FieldLabel htmlFor="totp-code">6-Digit Authenticator Code</FieldLabel>
              <TextInput
                id="totp-code"
                type="text"
                inputMode="numeric"
                autoFocus
                maxLength={6}
                placeholder="000000"
                className="font-secret text-center text-lg tracking-[0.35em]"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
              />
            </div>
            <div className="flex gap-2">
              <Button
                type="submit"
                variant="primary"
                className="flex-1"
                disabled={busy || totpCode.length !== 6 || backoffSecs > 0}
              >
                {busy ? "Verifying…" : "Verify & Unlock"}
              </Button>
            </div>
          </form>
        ) : status.initialized && !recoveryOpen ? (
          <form onSubmit={handleUnlock} className="space-y-4">
            <div>
              <FieldLabel htmlFor="unlock-master">Master Password</FieldLabel>
              <div className="relative">
                <TextInput
                  id="unlock-master"
                  type={showPwd ? "text" : "password"}
                  autoFocus
                  placeholder="Enter your Master Password"
                  className="pr-9 font-secret"
                  value={masterPwd}
                  onChange={(e) => setMasterPwd(e.target.value)}
                  onKeyDown={(e) => {
                    if (!e.repeat) cadenceRef.current.recordKeyDown();
                  }}
                  onKeyUp={() => cadenceRef.current.recordKeyUp()}
                />
                <button
                  type="button"
                  onClick={() => setShowPwd((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                  aria-label="Toggle password visibility"
                >
                  {showPwd ? <EyeSlash size={16} /> : <Eye size={16} />}
                </button>
              </div>
            </div>
            <Button
              type="submit"
              variant="primary"
              className="w-full"
              disabled={busy || hwBusyId !== null || !masterPwd || backoffSecs > 0}
            >
              {backoffSecs > 0
                ? `Cooldown (${backoffSecs}s)`
                : busy
                  ? "Deriving Master KEK…"
                  : "Unlock Vault"}
            </Button>

            {hwSlots.length > 0 && (
              <div className="pt-3 border-t border-[var(--border-hairline)] space-y-2">
                <div className="text-[11px] uppercase tracking-wider text-[var(--text-muted)] text-center">
                  Hardware Quick-Unlock
                </div>
                <div className="space-y-1.5">
                  {hwSlots.map((slot) => (
                    <Button
                      key={slot.id}
                      type="button"
                      variant="secondary"
                      className="w-full justify-center"
                      disabled={busy || hwBusyId !== null || backoffSecs > 0}
                      onClick={() => handleHwUnlock(slot.id)}
                    >
                      {slot.slot_kind === "windows_hello" ? (
                        <Fingerprint size={16} className="text-[var(--accent-primary)]" />
                      ) : (
                        <Key size={16} className="text-[var(--accent-primary)]" />
                      )}
                      {hwBusyId === slot.id
                        ? "Waiting for Hardware Verification…"
                        : slot.slot_kind === "windows_hello"
                          ? `Unlock with ${slot.label}`
                          : `Touch FIDO2 Key (${slot.label})`}
                    </Button>
                  ))}
                </div>
              </div>
            )}

            {status.has_shamir_recovery && (
              <div className="pt-2 text-center">
                <button
                  type="button"
                  onClick={() => {
                    setRecoveryOpen(true);
                    setError(null);
                  }}
                  className="text-[12px] text-[var(--accent-primary)] hover:underline cursor-pointer"
                >
                  Forgot Master Password? Recover with Shamir Shares
                </button>
              </div>
            )}
          </form>
        ) : null}

        {recoveryOpen && status.initialized && !totpStep && (
          <form
            onSubmit={handleShamirRecover}
            className="pt-3 border-t border-[var(--border-hairline)] space-y-3"
          >
            <div className="flex items-center gap-2 text-[13px] font-semibold text-[var(--text-primary)]">
              <Shield size={16} className="text-[var(--accent-primary)]" />
              Shamir M-of-N Emergency Recovery
            </div>
            <div className="space-y-2">
              {shareInputs.map((val, idx) => (
                <TextInput
                  key={idx}
                  value={val}
                  onChange={(e) => {
                    const next = [...shareInputs];
                    next[idx] = e.target.value;
                    setShareInputs(next);
                  }}
                  placeholder={`Paste NKSH1 Share #${idx + 1}`}
                  className="font-secret text-[12px]"
                />
              ))}
              <button
                type="button"
                onClick={() => setShareInputs((s) => [...s, ""])}
                className="text-[11.5px] text-[var(--accent-primary)] hover:underline cursor-pointer"
              >
                + Add Another Share Input
              </button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <div>
                <FieldLabel htmlFor="rec-new-pw">New Master Password</FieldLabel>
                <TextInput
                  id="rec-new-pw"
                  type="password"
                  className="font-secret"
                  value={recNewPwd}
                  onChange={(e) => setRecNewPwd(e.target.value)}
                />
              </div>
              <div>
                <FieldLabel htmlFor="rec-conf-pw">Confirm New</FieldLabel>
                <TextInput
                  id="rec-conf-pw"
                  type="password"
                  className="font-secret"
                  value={recConfPwd}
                  onChange={(e) => setRecConfPwd(e.target.value)}
                />
              </div>
            </div>
            <Button
              type="submit"
              variant="primary"
              className="w-full"
              disabled={busy || shareInputs.filter((s) => s.trim()).length < 2 || !recNewPwd || !recConfPwd}
            >
              {busy ? "Reconstructing Key & Resetting…" : "Recover Vault & Reset Password"}
            </Button>
            <div className="text-center">
              <button
                type="button"
                onClick={() => {
                  setRecoveryOpen(false);
                  setError(null);
                }}
                className="text-[12px] text-[var(--text-secondary)] hover:underline cursor-pointer"
              >
                Back to Master Password Unlock
              </button>
            </div>
          </form>
        )}

        {!status.initialized && !totpStep && (
          <form onSubmit={handleCreate} className="space-y-4">
            <div>
              <FieldLabel htmlFor="create-master">Create Master Password</FieldLabel>
              <div className="relative">
                <TextInput
                  id="create-master"
                  type={showPwd ? "text" : "password"}
                  autoFocus
                  placeholder="Min 8 chars, strong mix"
                  className="pr-9 font-secret"
                  value={masterPwd}
                  onChange={(e) => setMasterPwd(e.target.value)}
                  onKeyDown={(e) => {
                    if (!e.repeat) cadenceRef.current.recordKeyDown();
                  }}
                  onKeyUp={() => cadenceRef.current.recordKeyUp()}
                />
                <button
                  type="button"
                  onClick={() => setShowPwd((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                >
                  {showPwd ? <EyeSlash size={16} /> : <Eye size={16} />}
                </button>
              </div>
              {strengthScore && (
                <div className="mt-2 flex items-center justify-between text-[11px]">
                  <div className="flex-1 h-1.5 rounded-full bg-[var(--bg-canvas)] overflow-hidden mr-2.5">
                    <div
                      className="h-full transition-all duration-200"
                      style={{
                        width: `${strengthScore.strength}%`,
                        backgroundColor:
                          strengthScore.strength >= 70
                            ? "var(--accent-primary)"
                            : strengthScore.strength >= 40
                              ? "var(--warning)"
                              : "var(--danger)",
                      }}
                    />
                  </div>
                  <Badge
                    tone={
                      strengthScore.strength >= 70
                        ? "emerald"
                        : strengthScore.strength >= 40
                          ? "warning"
                          : "danger"
                    }
                  >
                    {strengthScore.label} ({strengthScore.strength}/100)
                  </Badge>
                </div>
              )}
            </div>
            <div>
              <FieldLabel htmlFor="confirm-master">Confirm Master Password</FieldLabel>
              <TextInput
                id="confirm-master"
                type={showPwd ? "text" : "password"}
                placeholder="Re-enter Master Password"
                className="font-secret"
                value={confirmPwd}
                onChange={(e) => setConfirmPwd(e.target.value)}
              />
            </div>
            <Button
              type="submit"
              variant="primary"
              className="w-full"
              disabled={busy || !masterPwd || !confirmPwd}
            >
              {busy ? "Generating PQC Keys…" : "Create Vault"}
            </Button>
          </form>
        )}
      </div>
    </div>
  );
};
