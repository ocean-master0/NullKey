import React, { useState } from "react";
import {
  CaretDown,
  CloudCheck,
  Command,
  CreditCard,
  Export,
  FileLock,
  GearSix,
  Heartbeat,
  IdentificationCard,
  Key,
  Keyhole,
  Lock,
  NotePencil,
  Robot,
  ShareNetwork,
  ShieldCheck,
  SidebarSimple,
  SlidersHorizontal,
} from "@phosphor-icons/react";
import { AppLogo } from "../components/AppLogo";
import type { ProfilesListResponse } from "../lib/ipc";
import type { WorkspaceId } from "./CommandPalette";

const PROFILE_DOT_COLORS: Record<string, string> = {
  emerald: "bg-emerald-400",
  sky: "bg-sky-400",
  amber: "bg-amber-400",
  rose: "bg-rose-400",
  violet: "bg-violet-400",
};

interface NavItem {
  id: WorkspaceId;
  label: string;
  icon: React.ReactNode;
}

const NAV_GROUPS: { title: string; items: NavItem[] }[] = [
  {
    title: "Vault",
    items: [
      { id: "passwords", label: "Passwords", icon: <Key size={16} /> },
      { id: "cards", label: "Cards & Banking", icon: <CreditCard size={16} /> },
      { id: "identities", label: "Identities & Wi-Fi", icon: <IdentificationCard size={16} /> },
      { id: "notes", label: "Secure Notes", icon: <NotePencil size={16} /> },
      { id: "files", label: "Vault Files", icon: <FileLock size={16} /> },
      { id: "quantum-safe", label: "Quantum Safe", icon: <ShieldCheck size={16} /> },
      { id: "backup-codes", label: "Backup Codes", icon: <Keyhole size={16} /> },
    ],
  },
  {
    title: "Security",
    items: [
      { id: "health", label: "Health", icon: <Heartbeat size={16} /> },
      { id: "generator", label: "Generator", icon: <SlidersHorizontal size={16} /> },
      { id: "ai", label: "AI Assistant", icon: <Robot size={16} /> },
    ],
  },
  {
    title: "Transfer",
    items: [
      { id: "share", label: "Secure Share", icon: <ShareNetwork size={16} /> },
      { id: "export", label: "Export & Decrypt", icon: <Export size={16} /> },
      { id: "sync", label: "Cloud Sync", icon: <CloudCheck size={16} /> },
    ],
  },
];

interface WorkspaceLayoutProps {
  active: WorkspaceId;
  onSelect: (id: WorkspaceId) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  autoLockMinutes: number;
  pqFingerprint: string | null;
  profiles?: ProfilesListResponse | null;
  onSwitchProfile?: (profileId: string) => void;
  onOpenPalette: () => void;
  onLockVault: () => void;
  children: React.ReactNode;
}

export const WorkspaceLayout: React.FC<WorkspaceLayoutProps> = ({
  active,
  onSelect,
  collapsed,
  onToggleCollapse,
  autoLockMinutes,
  pqFingerprint,
  profiles,
  onSwitchProfile,
  onOpenPalette,
  onLockVault,
  children,
}) => {
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);
  const activeProfile =
    profiles?.profiles.find((p) => p.id === profiles.active_profile_id) ??
    profiles?.profiles[0] ??
    null;
  return (
    <div className="h-screen w-screen flex flex-col bg-[var(--bg-canvas)] overflow-hidden">
      <div className="flex-1 flex min-h-0">
        {/* Pane 1: Slim Navigation Rail */}
        <aside
          className={`${
            collapsed ? "w-[60px]" : "w-[216px]"
          } shrink-0 border-r border-[var(--border-hairline)] bg-[var(--bg-surface)] flex flex-col justify-between transition-[width] duration-150`}
        >
          <div className="p-2.5 pb-1 space-y-3 shrink-0">
            {/* Brand Header + Collapse Toggle */}
            <div className="flex items-center justify-between px-1.5 py-1">
              {!collapsed && (
                <div className="flex items-center gap-2.5 min-w-0">
                  <AppLogo size={26} />
                  <span className="text-[15px] font-semibold tracking-tight text-[var(--text-primary)] truncate">
                    NullKey
                  </span>
                </div>
              )}
              <button
                type="button"
                onClick={onToggleCollapse}
                title="Toggle sidebar (Ctrl+B)"
                className="p-1.5 rounded-[6px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] cursor-pointer mx-auto"
              >
                <SidebarSimple size={15} />
              </button>
            </div>

            {activeProfile && (
              <div className="relative px-1">
                <button
                  type="button"
                  onClick={() => setProfileMenuOpen((v) => !v)}
                  title={`Active Profile: ${activeProfile.name}`}
                  className={`w-full flex items-center ${
                    collapsed ? "justify-center px-1.5" : "justify-between px-2.5"
                  } py-1.5 rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] hover:bg-[var(--bg-hover)] text-[12px] text-[var(--text-primary)] cursor-pointer`}
                >
                  <span className="flex items-center gap-2 min-w-0">
                    <span
                      className={`w-2 h-2 rounded-full shrink-0 ${
                        PROFILE_DOT_COLORS[activeProfile.color] ?? "bg-emerald-400"
                      }`}
                    />
                    {!collapsed && <span className="truncate font-medium">{activeProfile.name}</span>}
                  </span>
                  {!collapsed && <CaretDown size={13} className="text-[var(--text-muted)] shrink-0" />}
                </button>

                {profileMenuOpen && (
                  <div
                    className={`${
                      collapsed
                        ? "absolute left-full top-0 ml-2 w-56 z-40"
                        : "mt-1 z-20"
                    } rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-elevated)] p-1.5 space-y-1 shadow-lg`}
                  >
                    {profiles?.profiles.map((p) => (
                      <button
                        key={p.id}
                        type="button"
                        disabled={!p.dir_accessible || p.active}
                        onClick={() => {
                          setProfileMenuOpen(false);
                          if (!p.active && onSwitchProfile) onSwitchProfile(p.id);
                        }}
                        className={`w-full text-left px-2 py-1.5 rounded-[5px] text-[11.5px] flex items-center gap-2 ${
                          p.active
                            ? "bg-[var(--bg-selected)] text-[var(--accent-primary)] font-medium"
                            : p.dir_accessible
                              ? "text-[var(--text-primary)] hover:bg-[var(--bg-hover)] cursor-pointer"
                              : "text-[var(--text-muted)] opacity-60 cursor-not-allowed"
                        }`}
                      >
                        <span
                          className={`w-2 h-2 rounded-full shrink-0 ${
                            PROFILE_DOT_COLORS[p.color] ?? "bg-emerald-400"
                          }`}
                        />
                        <span className="truncate flex-1">
                          {p.active ? p.name : `Lock & Switch → ${p.name}`}
                        </span>
                      </button>
                    ))}
                    <button
                      type="button"
                      onClick={() => {
                        setProfileMenuOpen(false);
                        onSelect("settings");
                      }}
                      className="w-full text-left px-2 py-1 rounded-[5px] text-[11px] text-[var(--accent-primary)] hover:bg-[var(--bg-hover)] cursor-pointer border-t border-[var(--border-hairline)] pt-1.5"
                    >
                      Manage Profiles…
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>

          <div className="px-2.5 pb-2.5 space-y-4 overflow-y-auto flex-1 min-h-0">

            {/* Grouped Nav Sections */}
            {NAV_GROUPS.map((group) => (
              <div key={group.title} className="space-y-0.5">
                {!collapsed && (
                  <div className="px-2 pb-1 text-[10.5px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                    {group.title}
                  </div>
                )}
                {group.items.map((item) => {
                  const isActive = active === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      title={collapsed ? item.label : undefined}
                      onClick={() => onSelect(item.id)}
                      className={`w-full flex items-center ${
                        collapsed ? "justify-center px-0" : "gap-2.5 px-2.5"
                      } py-2 rounded-[6px] text-[13.5px] transition-colors cursor-pointer ${
                        isActive
                          ? "bg-[var(--bg-selected)] text-[var(--accent-primary)] font-medium border border-emerald-500/20"
                          : "text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] border border-transparent"
                      }`}
                    >
                      <span className="shrink-0">{item.icon}</span>
                      {!collapsed && <span className="truncate">{item.label}</span>}
                    </button>
                  );
                })}
              </div>
            ))}
          </div>

          {/* Bottom-Pinned Settings + Lock */}
          <div className="p-2.5 border-t border-[var(--border-hairline)] space-y-1">
            <button
              type="button"
              title="Settings & 2FA"
              onClick={() => onSelect("settings")}
              className={`w-full flex items-center ${
                collapsed ? "justify-center px-0" : "gap-2.5 px-2.5"
              } py-2 rounded-[6px] text-[13.5px] cursor-pointer ${
                active === "settings"
                  ? "bg-[var(--bg-selected)] text-[var(--accent-primary)] font-medium border border-emerald-500/20"
                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] border border-transparent"
              }`}
            >
              <GearSix size={17} />
              {!collapsed && <span>Settings & 2FA</span>}
            </button>
            <button
              type="button"
              title="Lock Vault (Ctrl+L)"
              onClick={onLockVault}
              className={`w-full flex items-center ${
                collapsed ? "justify-center px-0" : "gap-2.5 px-2.5"
              } py-2 rounded-[6px] text-[13.5px] text-[var(--text-secondary)] hover:text-[var(--danger)] hover:bg-red-500/10 cursor-pointer`}
            >
              <Lock size={17} />
              {!collapsed && <span>Lock Vault</span>}
            </button>
          </div>
        </aside>

        {/* Main Workspace Stage (Pane 2 + Pane 3 or Single Focused Workspace) */}
        <main className="flex-1 min-w-0 min-h-0">{children}</main>
      </div>

      {/* Bottom 28px Status Strip */}
      <footer className="h-[28px] shrink-0 border-t border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3 flex items-center justify-between text-[11px] text-[var(--text-secondary)]">
        <div className="flex items-center gap-3 min-w-0">
          <span className="inline-flex items-center gap-1.5 text-[var(--accent-primary)] font-medium">
            <span className="w-1.5 h-1.5 rounded-full bg-[var(--accent-primary)]" />
            ML-KEM-1024 + XChaCha20 Active
          </span>
          {pqFingerprint && (
            <span className="hidden sm:inline font-secret text-[var(--text-muted)]">
              FP: {pqFingerprint.slice(0, 14)}…
            </span>
          )}
        </div>
        <div className="flex items-center gap-4">
          <span>Auto-lock: {autoLockMinutes}m</span>
          <button
            type="button"
            onClick={onOpenPalette}
            className="inline-flex items-center gap-1 hover:text-[var(--text-primary)] cursor-pointer"
          >
            <Command size={12} />
            <span>Ctrl+K Palette</span>
          </button>
        </div>
      </footer>
    </div>
  );
};
