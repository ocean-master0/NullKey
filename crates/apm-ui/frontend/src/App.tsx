import React, { useEffect, useRef, useState } from "react";
import {
  callIpc,
  parseIpcError,
  subscribeEvent,
  type AuditVerificationReport,
  type AuthStatus,
  type BehavioralStepUpEvent,
  type ClipboardCountdownEvent,
  type PasswordSummary,
  type ProfilesListResponse,
  type ShareLinkInfo,
  type SshSignRequestEvent,
} from "./lib/ipc";
import { startBehavioralCollector, type BehavioralCollectorHandle } from "./lib/behavioralCollector";
import { BehavioralStepUpModal } from "./components/BehavioralStepUpModal";
import { SshSignConfirmModal } from "./components/SshSignConfirmModal";
import { AuthScreens } from "./features/auth/AuthScreens";
import { PasswordsWorkspace } from "./features/passwords/PasswordsWorkspace";
import { CardsWorkspace } from "./features/cards/CardsWorkspace";
import { IdentitiesWorkspace } from "./features/identities/IdentitiesWorkspace";
import { NotesWorkspace } from "./features/notes/NotesWorkspace";
import { FilesWorkspace } from "./features/files/FilesWorkspace";
import { QuantumSafeWorkspace } from "./features/quantum-safe/QuantumSafeWorkspace";
import { GeneratorWorkspace } from "./features/generator/GeneratorWorkspace";
import { HealthWorkspace } from "./features/health/HealthWorkspace";
import { BackupCodesWorkspace } from "./features/backup-codes/BackupCodesWorkspace";
import { ShareWorkspace } from "./features/share/ShareWorkspace";
import { ExportWorkspace } from "./features/export/ExportWorkspace";
import { SyncWorkspace } from "./features/sync/SyncWorkspace";
import { AiWorkspace } from "./features/ai/AiWorkspace";
import { SettingsWorkspace } from "./features/settings/SettingsWorkspace";
import { WorkspaceLayout } from "./app/WorkspaceLayout";
import { CommandPalette, type WorkspaceId } from "./app/CommandPalette";
import { ClipboardPill } from "./app/ClipboardPill";

export const App: React.FC = () => {
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [workspace, setWorkspace] = useState<WorkspaceId>("passwords");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);

  const [selectedPasswordId, setSelectedPasswordId] = useState<number | null>(null);
  const [selectedNoteId, setSelectedNoteId] = useState<number | null>(null);
  const [prefillPassword, setPrefillPassword] = useState<string | null>(null);
  const [pwdFocusTrigger, setPwdFocusTrigger] = useState(0);
  const [newPwdTrigger, setNewPwdTrigger] = useState(0);

  const [clipboardState, setClipboardState] = useState<ClipboardCountdownEvent | null>(null);
  const [migrationBanner, setMigrationBanner] = useState<string | null>(null);
  const [auditBanner, setAuditBanner] = useState<AuditVerificationReport | null>(null);
  const [stepUpEvent, setStepUpEvent] = useState<BehavioralStepUpEvent | null>(null);
  const [sshConfirmQueue, setSshConfirmQueue] = useState<SshSignRequestEvent[]>([]);
  const sshConfirmReq = sshConfirmQueue[0] ?? null;
  const [profiles, setProfiles] = useState<ProfilesListResponse | null>(null);
  const [shareInfo, setShareInfo] = useState<ShareLinkInfo | null>(null);
  const [appError, setAppError] = useState<string | null>(null);

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const collectorRef = useRef<BehavioralCollectorHandle | null>(null);
  const stepUpOpenRef = useRef(false);
  stepUpOpenRef.current = stepUpEvent !== null;
  const sshConfirmOpenRef = useRef(false);
  sshConfirmOpenRef.current = sshConfirmReq !== null;
  const refreshSeqRef = useRef(0);
  const profileSeqRef = useRef(0);

  const refreshProfiles = async () => {
    const seq = ++profileSeqRef.current;
    const res = await callIpc<ProfilesListResponse>("profiles_list").catch(() => null);
    if (res && seq === profileSeqRef.current) setProfiles(res);
  };

  const refreshAuth = async () => {
    const seq = ++refreshSeqRef.current;
    const [st] = await Promise.all([
      callIpc<AuthStatus>("auth_status"),
      refreshProfiles(),
    ]);
    if (seq !== refreshSeqRef.current) return;
    setAuthStatus(st);
    document.documentElement.classList.remove("dark", "light");
    document.documentElement.classList.add(st.theme === "light" ? "light" : "dark");
    if (!st.locked && st.migrated_from_v1) {
      setMigrationBanner(
        st.quarantined_count > 0
          ? `Migrated V1 vault cleanly to Post-Quantum V2 (${st.quarantined_count} legacy entries flagged for Repair).`
          : "Migrated V1 vault cleanly to Post-Quantum V2.",
      );
    }
    if (!st.locked) {
      callIpc<AuditVerificationReport>("audit_status")
        .then((rep) => {
          if (seq !== refreshSeqRef.current) return;
          setAuditBanner(rep.tamper_detected || rep.unseen_alert_count > 0 ? rep : null);
        })
        .catch(() => {
          if (seq === refreshSeqRef.current) setAuditBanner(null);
        });
    } else {
      setAuditBanner(null);
      setMigrationBanner(null);
    }
  };

  useEffect(() => {
    refreshAuth().catch((err) => setAppError(parseIpcError(err).message));

    let active = true;
    const unsubs: Array<() => void> = [];
    const register = (promise: Promise<() => void>) => {
      promise
        .then((fn) => {
          if (active) unsubs.push(fn);
          else fn();
        })
        .catch(() => {});
    };

    register(
      subscribeEvent<{ reason: string }>("vault-locked", () => {
        setSelectedPasswordId(null);
        setSelectedNoteId(null);
        setPrefillPassword(null);
        setShareInfo(null);
        setPaletteOpen(false);
        setClipboardState(null);
        setAuditBanner(null);
        setMigrationBanner(null);
        setStepUpEvent(null);
        setSshConfirmQueue([]);
        setAppError(null);
        refreshAuth().catch(() => {});
      }),
    );

    register(
      subscribeEvent<SshSignRequestEvent>("ssh-agent-sign-request", (ev) =>
        setSshConfirmQueue((prev) =>
          prev.some((r) => r.request_id === ev.request_id) ? prev : [...prev, ev],
        ),
      ),
    );

    register(
      subscribeEvent<ClipboardCountdownEvent>("clipboard-countdown", (ev) => {
        setClipboardState(ev.active ? ev : null);
      }),
    );

    register(
      subscribeEvent<BehavioralStepUpEvent>("behavioral-stepup-required", (ev) =>
        setStepUpEvent(ev),
      ),
    );

    register(
      subscribeEvent<void>("behavioral-stepup-cleared", () => {
        setStepUpEvent(null);
      }),
    );

    register(
      subscribeEvent<ProfilesListResponse>("profile-switched", (next) => {
        setProfiles(next);
        setSelectedPasswordId(null);
        setSelectedNoteId(null);
        setPrefillPassword(null);
        setShareInfo(null);
        setPaletteOpen(false);
        setClipboardState(null);
        setAuditBanner(null);
        setMigrationBanner(null);
        setStepUpEvent(null);
        setSshConfirmQueue([]);
        setAppError(null);
        refreshAuth().catch(() => {});
      }),
    );

    return () => {
      active = false;
      for (const u of unsubs) u();
    };
  }, []);

  // Global desktop keyboard shortcuts & throttled activity heartbeat
  useEffect(() => {
    if (!authStatus || authStatus.locked) return;

    let lastTouch = 0;
    const notifyActivity = () => {
      if (stepUpOpenRef.current || sshConfirmOpenRef.current) return;
      const now = Date.now();
      if (now - lastTouch > 15_000) {
        lastTouch = now;
        callIpc("auth_touch_activity").catch(() => {});
      }
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (stepUpOpenRef.current || sshConfirmOpenRef.current) return;
      notifyActivity();
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "b") {
        e.preventDefault();
        setSidebarCollapsed((v) => !v);
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "l") {
        e.preventDefault();
        handleLock();
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "n") {
        e.preventDefault();
        setWorkspace("passwords");
        setNewPwdTrigger((n) => n + 1);
      } else if (
        e.key === "/" &&
        !paletteOpen &&
        document.activeElement?.tagName !== "INPUT" &&
        document.activeElement?.tagName !== "TEXTAREA"
      ) {
        e.preventDefault();
        setWorkspace("passwords");
        setTimeout(() => searchInputRef.current?.focus(), 20);
      }
    };

    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("mousedown", notifyActivity);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("mousedown", notifyActivity);
    };
  }, [authStatus?.locked, paletteOpen]);

  // Continuous behavioral collector runs cleanly whenever vault is unlocked
  useEffect(() => {
    if (!authStatus || authStatus.locked) return;
    collectorRef.current = startBehavioralCollector({
      paused: () => stepUpOpenRef.current,
    });
    return () => {
      collectorRef.current?.stop();
      collectorRef.current = null;
    };
  }, [authStatus?.locked]);

  const handleLock = async () => {
    try {
      await callIpc("auth_lock");
      setSelectedPasswordId(null);
      setSelectedNoteId(null);
      setPrefillPassword(null);
      setShareInfo(null);
      setClipboardState(null);
      setAuditBanner(null);
      setMigrationBanner(null);
      setAppError(null);
      await refreshAuth();
    } catch (err) {
      setAppError(parseIpcError(err).message);
    }
  };

  const handleFixSiteFromHealth = async (site: string) => {
    try {
      const list = await callIpc<PasswordSummary[]>("passwords_list", { query: site });
      const match = list.find((p) => p.website.toLowerCase() === site.toLowerCase()) ?? list[0];
      if (match) {
        setSelectedPasswordId(match.id);
        setPwdFocusTrigger((n) => n + 1);
      }
      setWorkspace("passwords");
    } catch (err) {
      setAppError(parseIpcError(err).message);
    }
  };

  if (!authStatus) {
    return (
      <div className="h-screen w-screen flex items-center justify-center bg-[var(--bg-canvas)] text-[var(--text-secondary)] text-[13px]">
        Initializing Post-Quantum Vault…
      </div>
    );
  }

  if (authStatus.locked) {
    return (
      <AuthScreens
        status={authStatus}
        profiles={profiles}
        onProfilesChanged={setProfiles}
        onAuthenticated={refreshAuth}
      />
    );
  }

  return (
    <>
      <WorkspaceLayout
        active={workspace}
        onSelect={setWorkspace}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((v) => !v)}
        autoLockMinutes={authStatus.auto_lock_minutes}
        pqFingerprint={authStatus.pq_fingerprint}
        profiles={profiles}
        onSwitchProfile={(profileId) => {
          callIpc<ProfilesListResponse>("profiles_switch", { profileId })
            .then((next) => {
              setProfiles(next);
              setPrefillPassword(null);
              setShareInfo(null);
              setAppError(null);
              refreshAuth().catch((err) => setAppError(parseIpcError(err).message));
            })
            .catch((err) => setAppError(parseIpcError(err).message));
        }}
        onOpenPalette={() => setPaletteOpen(true)}
        onLockVault={handleLock}
      >
        {appError && (
          <div className="bg-red-500/15 border-b border-red-500/35 px-4 py-1.5 text-[12px] text-[var(--danger)] flex justify-between items-center">
            <span>{appError}</span>
            <button
              type="button"
              onClick={() => setAppError(null)}
              className="text-[11px] underline cursor-pointer"
            >
              Dismiss
            </button>
          </div>
        )}

        {migrationBanner && (
          <div className="bg-emerald-500/12 border-b border-emerald-500/25 px-4 py-1.5 text-[12px] text-[var(--accent-primary)] flex justify-between items-center">
            <span>{migrationBanner}</span>
            <button
              type="button"
              onClick={() => setMigrationBanner(null)}
              className="text-[11px] underline cursor-pointer"
            >
              Dismiss
            </button>
          </div>
        )}

        {auditBanner && (auditBanner.tamper_detected || auditBanner.unseen_alert_count > 0) && (
          <div
            className={`border-b px-4 py-1.5 text-[12px] flex flex-wrap gap-2 justify-between items-center ${
              auditBanner.tamper_detected
                ? "bg-red-500/15 border-red-500/35 text-[var(--danger)]"
                : "bg-amber-500/12 border-amber-500/30 text-amber-300"
            }`}
          >
            <span>
              {auditBanner.tamper_detected
                ? `Security Alert: Audit log tamper detected near sequence #${auditBanner.broken_at_seq ?? "?"}. Inspect Settings immediately.`
                : `Intruder Alert: ${auditBanner.unseen_alert_count} failed unlock or security event(s) recorded${
                    auditBanner.latest_alert_timestamp
                      ? ` (latest: ${auditBanner.latest_alert_timestamp})`
                      : ""
                  }.`}
            </span>
            <div className="flex items-center gap-3 shrink-0">
              <button
                type="button"
                onClick={() => setWorkspace("settings")}
                className="text-[11px] font-semibold underline cursor-pointer"
              >
                View Audit Log
              </button>
              <button
                type="button"
                onClick={() => {
                  callIpc("audit_acknowledge", { lastSeq: auditBanner.last_seq })
                    .then(() => setAuditBanner(null))
                    .catch((err) => setAppError(parseIpcError(err).message));
                }}
                className="text-[11px] underline cursor-pointer"
              >
                Acknowledge
              </button>
            </div>
          </div>
        )}

        {workspace === "passwords" && (
          <PasswordsWorkspace
            selectedId={selectedPasswordId}
            onSelectId={setSelectedPasswordId}
            prefillPassword={prefillPassword}
            onConsumePrefill={() => setPrefillPassword(null)}
            focusTrigger={pwdFocusTrigger}
            startNewTrigger={newPwdTrigger}
            searchInputRef={searchInputRef}
          />
        )}
        {workspace === "cards" && <CardsWorkspace />}
        {workspace === "identities" && <IdentitiesWorkspace />}
        {workspace === "notes" && (
          <NotesWorkspace selectedId={selectedNoteId} onSelectId={setSelectedNoteId} />
        )}
        {workspace === "files" && <FilesWorkspace />}
        {workspace === "quantum-safe" && <QuantumSafeWorkspace />}
        {workspace === "generator" && (
          <GeneratorWorkspace
            onUseInNewLogin={(pwd) => {
              setPrefillPassword(pwd);
              setWorkspace("passwords");
            }}
          />
        )}
        {workspace === "health" && <HealthWorkspace onFixSite={handleFixSiteFromHealth} />}
        {workspace === "backup-codes" && <BackupCodesWorkspace />}
        {workspace === "share" && (
          <ShareWorkspace shareInfo={shareInfo} onShareInfoChange={setShareInfo} />
        )}
        {workspace === "export" && <ExportWorkspace />}
        {workspace === "sync" && <SyncWorkspace />}
        {workspace === "ai" && <AiWorkspace />}
        {workspace === "settings" && (
          <SettingsWorkspace
            theme={authStatus.theme}
            onThemeChange={(theme) => {
              document.documentElement.classList.remove("dark", "light");
              document.documentElement.classList.add(theme);
              setAuthStatus((prev) => (prev ? { ...prev, theme } : prev));
            }}
            onAutoLockChange={(auto_lock_minutes) =>
              setAuthStatus((prev) => (prev ? { ...prev, auto_lock_minutes } : prev))
            }
            onAuditAcknowledged={() => setAuditBanner(null)}
            onProfilesChanged={setProfiles}
          />
        )}
      </WorkspaceLayout>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onNavigate={setWorkspace}
        onOpenPassword={(id) => {
          setSelectedPasswordId(id);
          setPwdFocusTrigger((n) => n + 1);
          setWorkspace("passwords");
        }}
        onOpenNote={(id) => {
          setSelectedNoteId(id);
          setWorkspace("notes");
        }}
        onLockVault={handleLock}
      />

      <ClipboardPill state={clipboardState} />

      <BehavioralStepUpModal
        event={stepUpEvent}
        getRecentWindow={() => collectorRef.current?.getSnapshot() ?? null}
        onCleared={() => setStepUpEvent(null)}
        onForceLock={handleLock}
      />

      <SshSignConfirmModal
        request={sshConfirmReq}
        onResolved={() =>
          setSshConfirmQueue((prev) =>
            prev.length > 0 ? prev.slice(1) : prev,
          )
        }
      />
    </>
  );
};
