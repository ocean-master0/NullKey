import React, { useEffect, useState } from "react";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import {
  CloudArrowDown,
  CloudArrowUp,
  CloudCheck,
  DeviceMobile,
  PlugsConnected,
  QrCode,
  ShieldWarning,
  StopCircle,
  Trash,
} from "@phosphor-icons/react";
import { Badge, Button, FieldLabel, TextInput } from "../../components/UiPrimitives";
import {
  callIpc,
  parseIpcError,
  type CloudFileInfo,
  type P2pSyncStatusView,
  type SyncStatusView,
} from "../../lib/ipc";

export const SyncWorkspace: React.FC = () => {
  const [status, setStatus] = useState<SyncStatusView | null>(null);
  const [files, setFiles] = useState<CloudFileInfo[]>([]);
  const [credsPath, setCredsPath] = useState("");
  const [intervalMins, setIntervalMins] = useState(30);
  const [autoEnabled, setAutoEnabled] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [p2pStatus, setP2pStatus] = useState<P2pSyncStatusView | null>(null);
  const [p2pMode, setP2pMode] = useState<"pair" | "sync">("pair");
  const [p2pHost, setP2pHost] = useState("");
  const [p2pBusy, setP2pBusy] = useState(false);
  const [p2pError, setP2pError] = useState<string | null>(null);
  const [p2pZoomed, setP2pZoomed] = useState(false);
  const [nowUnix, setNowUnix] = useState(() => Math.floor(Date.now() / 1000));

  const loadP2pStatus = async () => {
    try {
      const st = await callIpc<P2pSyncStatusView>("sync_p2p_status");
      setP2pStatus(st);
    } catch {
      // Non-fatal if locked or unavailable.
    }
  };

  const loadStatus = async () => {
    try {
      const st = await callIpc<SyncStatusView>("sync_status");
      setStatus(st);
      setAutoEnabled(st.auto_sync_enabled);
      setIntervalMins(st.auto_sync_interval_minutes);
      if (st.authenticated) {
        const fl = await callIpc<CloudFileInfo[]>("sync_list_files");
        setFiles(fl);
      } else {
        setFiles([]);
      }
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  useEffect(() => {
    loadStatus();
    loadP2pStatus();
  }, []);

  useEffect(() => {
    if (!p2pStatus?.active) return;
    const poll = window.setInterval(() => {
      setNowUnix(Math.floor(Date.now() / 1000));
      void loadP2pStatus();
    }, 1000);
    return () => window.clearInterval(poll);
  }, [p2pStatus?.active]);

  const handleStartP2p = async () => {
    setP2pBusy(true);
    setP2pError(null);
    try {
      const st = await callIpc<P2pSyncStatusView>("sync_p2p_start_session", {
        mode: p2pMode,
        bindPort: null,
        preferredHost: p2pHost.trim() || null,
      });
      setNowUnix(Math.floor(Date.now() / 1000));
      setP2pStatus(st);
    } catch (err) {
      setP2pError(parseIpcError(err).message);
    } finally {
      setP2pBusy(false);
    }
  };

  const handleStopP2p = async () => {
    setP2pBusy(true);
    setP2pError(null);
    try {
      await callIpc("sync_p2p_stop_session");
      await loadP2pStatus();
    } catch (err) {
      setP2pError(parseIpcError(err).message);
    } finally {
      setP2pBusy(false);
    }
  };

  const handleUpgradeV3Sync = async () => {
    setP2pBusy(true);
    setP2pError(null);
    try {
      const st = await callIpc<P2pSyncStatusView>("sync_p2p_upgrade_to_v3_sync");
      setP2pStatus(st);
    } catch (err) {
      setP2pError(parseIpcError(err).message);
    } finally {
      setP2pBusy(false);
    }
  };

  const p2pRemaining =
    p2pStatus?.active && p2pStatus.exp_unix
      ? Math.max(0, p2pStatus.exp_unix - nowUnix)
      : 0;

  const pickCreds = async () => {
    const picked = await openDialog({
      multiple: false,
      filters: [{ name: "Google OAuth Credentials", extensions: ["json"] }],
    });
    if (typeof picked === "string") setCredsPath(picked);
  };

  const handleConnect = async () => {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      await callIpc("sync_connect_oauth", {
        credentialsPath: credsPath.trim() || null,
      });
      setMessage("Google Drive connected via PKCE OAuth.");
      await loadStatus();
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleUpload = async () => {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const fileId = await callIpc<string>("sync_upload_pqbak");
      setMessage(`Uploaded Post-Quantum .pqbak archive (Drive ID: ${fileId}).`);
      await loadStatus();
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleRestore = async (fileName?: string) => {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const summary = await callIpc<string>("sync_restore_pqbak", {
        fileName: fileName ?? null,
      });
      setMessage(summary);
      await loadStatus();
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleSaveAuto = async (nextEnabled: boolean, mins: number) => {
    setError(null);
    setBusy(true);
    try {
      await callIpc("sync_set_auto_sync", { enabled: nextEnabled, intervalMinutes: mins });
      setAutoEnabled(nextEnabled);
      setIntervalMins(mins);
      await loadStatus();
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="h-full overflow-y-auto bg-[var(--bg-canvas)] px-7 py-6">
      <div className="w-full space-y-5">
        <div className="flex items-center justify-between border-b border-[var(--border-hairline)] pb-4">
          <div>
            <h2 className="text-[20px] font-semibold text-[var(--text-primary)]">
              Post-Quantum Cloud Sync
            </h2>
            <p className="text-[13.5px] text-[var(--text-secondary)]">
              Vault SQLite compressed with Zstd, signed with ML-DSA-65 + Ed25519, sealed under
              ML-KEM-1024 + X25519 (.pqbak).
            </p>
          </div>
          <Badge tone={status?.authenticated ? "emerald" : "neutral"}>
            <CloudCheck size={14} />
            {status?.authenticated ? "Drive Connected" : "Disconnected"}
          </Badge>
        </div>

        {error && (
          <div className="rounded-[8px] border border-red-500/25 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)]">
            {error}
          </div>
        )}
        {message && (
          <div className="rounded-[8px] border border-emerald-500/25 bg-emerald-500/10 px-3 py-2 text-[12px] text-[var(--accent-primary)] selectable">
            {message}
          </div>
        )}

        {/* Local Wi-Fi / LAN P2P QR Sync (Zero Cloud) */}
        <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="flex items-center gap-2">
                <DeviceMobile size={16} className="text-[var(--accent-primary)]" />
                <h3 className="text-[14.5px] font-semibold text-[var(--text-primary)]">
                  Local Wi-Fi / LAN P2P Sync (Zero Cloud)
                </h3>
              </div>
              <p className="text-[12px] text-[var(--text-secondary)]">
                Direct phone pairing via one-time QR (`ML-KEM-1024 + X25519`, `ML-DSA-65 + Ed25519`).
                Zero cloud servers, 120s TTL, private-CIDR LAN/VPN IPs only.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <Badge tone={(p2pStatus?.schema_version ?? 2) >= 3 ? "emerald" : "warning"}>
                {(p2pStatus?.schema_version ?? 2) >= 3 ? "Sync Schema v3" : "Schema v2 (Read-Only Sync)"}
              </Badge>
              <Badge
                tone={
                  p2pStatus?.active
                    ? "emerald"
                    : p2pStatus?.state === "completed"
                      ? "emerald"
                      : p2pStatus?.state === "error"
                        ? "danger"
                        : "neutral"
                }
              >
                {p2pStatus?.active
                  ? `Waiting (${p2pRemaining}s)`
                  : p2pStatus?.state === "completed"
                    ? "Paired / Completed"
                    : p2pStatus?.state === "expired"
                      ? "QR Expired"
                      : p2pStatus?.state === "stopped"
                        ? "Stopped"
                        : p2pStatus?.state === "error"
                          ? "Error"
                          : "Idle"}
              </Badge>
            </div>
          </div>

          {(p2pStatus?.schema_version ?? 2) < 3 && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-amber-500/25 bg-amber-500/10 px-3 py-2 text-[12px]">
              <span className="text-[var(--text-secondary)]">
                Upgrade vault to <strong>Sync Schema v3</strong> (creates an automatic{" "}
                <code>.pre_aad_v4.db</code> backup first) to enable full bidirectional CRDT merge
                with NullKey Mobile.
              </span>
              <Button size="sm" variant="secondary" disabled={p2pBusy} onClick={handleUpgradeV3Sync}>
                Upgrade to Sync v3
              </Button>
            </div>
          )}

          {p2pError && (
            <div className="rounded-[8px] border border-red-500/25 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)]">
              {p2pError}
            </div>
          )}

          {p2pStatus?.last_message && !p2pError && (
            <div className="rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-3 py-2 text-[12px] text-[var(--text-secondary)]">
              {p2pStatus.last_message}
            </div>
          )}

          <div className="flex flex-wrap items-end gap-2">
            <div className="flex gap-1.5">
              <Button
                size="sm"
                variant={p2pMode === "pair" ? "primary" : "secondary"}
                disabled={p2pBusy || p2pStatus?.active}
                onClick={() => setP2pMode("pair")}
              >
                Pair New Phone
              </Button>
              <Button
                size="sm"
                variant={p2pMode === "sync" ? "primary" : "secondary"}
                disabled={p2pBusy || p2pStatus?.active}
                onClick={() => setP2pMode("sync")}
              >
                Sync Paired Phone
              </Button>
            </div>
            <div className="flex-1 min-w-[200px]">
              <FieldLabel htmlFor="p2p-host">Optional LAN / VPN IP Override</FieldLabel>
              <TextInput
                id="p2p-host"
                value={p2pHost}
                disabled={p2pBusy || p2pStatus?.active}
                onChange={(e) => setP2pHost(e.target.value)}
                placeholder="Auto-detect (e.g. 192.168.1.50 or 100.64.x.y)"
              />
            </div>
            {!p2pStatus?.active ? (
              <Button variant="primary" disabled={p2pBusy} onClick={handleStartP2p}>
                <QrCode size={15} />
                Generate QR (120s)
              </Button>
            ) : (
              <Button variant="danger" disabled={p2pBusy} onClick={handleStopP2p}>
                <StopCircle size={15} />
                Stop Session
              </Button>
            )}
          </div>

          {p2pStatus?.active && p2pStatus.qr_png_data_url && (
            <div className="flex flex-wrap items-center gap-5 rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-4">
              <div className="flex flex-col items-center gap-2">
                <img
                  src={p2pStatus.qr_png_data_url}
                  alt="NullKey LAN P2P pairing QR code"
                  onClick={() => setP2pZoomed(true)}
                  title="Click to enlarge QR"
                  style={{ imageRendering: "pixelated" }}
                  className="h-[300px] w-[300px] cursor-zoom-in rounded-[8px] bg-white p-4 border border-[var(--border-hairline)]"
                />
                <Button size="sm" variant="secondary" onClick={() => setP2pZoomed(true)}>
                  Enlarge QR (440px)
                </Button>
              </div>
              <div className="space-y-1.5 text-[12px] text-[var(--text-secondary)]">
                <div className="text-[13.5px] font-semibold text-[var(--text-primary)]">
                  Scan from NullKey Mobile ({p2pStatus.mode === "pair" ? "New Device Pair" : "Sync"})
                </div>
                <div>
                  Hosts:{" "}
                  <span className="font-secret text-[var(--text-primary)]">
                    {p2pStatus.hosts.join(", ")}:{p2pStatus.port}
                  </span>
                </div>
                <div>
                  Profile:{" "}
                  <span className="font-secret text-[var(--text-primary)]">
                    {p2pStatus.profile_id}
                  </span>
                </div>
                <div>
                  PQ Signing FP (SHA3-256):{" "}
                  <span className="font-secret text-[var(--text-primary)]">
                    {p2pStatus.fp_sha3 ? `${p2pStatus.fp_sha3.slice(0, 24)}…` : "—"}
                  </span>
                </div>
                <div>
                  Expires in:{" "}
                  <span className="font-secret text-[var(--accent-primary)]">{p2pRemaining}s</span>
                </div>
              </div>
            </div>
          )}

          {p2pZoomed && p2pStatus?.active && p2pStatus.qr_png_data_url && (
            <div
              className="fixed inset-0 z-50 flex flex-col items-center justify-center gap-4 bg-black/80 p-6"
              onClick={() => setP2pZoomed(false)}
            >
              <img
                src={p2pStatus.qr_png_data_url}
                alt="Enlarged NullKey LAN P2P QR code"
                style={{ imageRendering: "pixelated" }}
                className="h-[440px] w-[440px] max-w-[90vw] max-h-[80vh] rounded-[12px] bg-white p-5"
                onClick={(e) => e.stopPropagation()}
              />
              <Button variant="secondary" onClick={() => setP2pZoomed(false)}>
                Close Enlarged QR
              </Button>
            </div>
          )}

          {/* Firewall, AP Isolation & VPN Troubleshooting Hint Card */}
          <div className="rounded-[8px] border border-amber-500/25 bg-amber-500/10 p-3 space-y-1.5 text-[12px]">
            <div className="flex items-center gap-1.5 font-semibold text-[var(--text-primary)]">
              <ShieldWarning size={15} />
              Windows Firewall, AP Isolation &amp; Security Tips
            </div>
            <ul className="list-disc pl-5 space-y-1 text-[var(--text-secondary)]">
              <li>
                <strong>Windows Firewall:</strong> If your phone times out, allow NullKey on{" "}
                <strong>Private</strong> networks only (never Public Wi-Fi).
              </li>
              <li>
                <strong>Router AP Isolation:</strong> Guest Wi-Fi and some routers block
                device-to-device traffic — disable client isolation or use a phone hotspot.
              </li>
              <li>
                <strong>Private VPN:</strong> WireGuard / Tailscale CGNAT (
                <code>100.64.0.0/10</code>) IPs are supported. DNS names, loopback, link-local,
                and public IPs are blocked.
              </li>
              <li>
                <strong>Never share or screenshot this QR:</strong> A pairing QR grants one-time
                entry to transfer your vault snapshot and <code>pepper.key</code> over the
                encrypted PQ tunnel.
              </li>
            </ul>
          </div>
        </div>

        {/* Connection Panel */}
        <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-4 space-y-3">
          {!status?.authenticated ? (
            <>
              <FieldLabel htmlFor="sync-creds">OAuth credentials.json (or use GOOGLE_CLIENT_ID env)</FieldLabel>
              <div className="flex gap-2">
                <TextInput
                  id="sync-creds"
                  value={credsPath}
                  onChange={(e) => setCredsPath(e.target.value)}
                  placeholder="Path to Google OAuth client secrets JSON"
                />
                <Button variant="secondary" onClick={pickCreds}>
                  Browse
                </Button>
                <Button variant="primary" disabled={busy} onClick={handleConnect}>
                  <PlugsConnected size={15} />
                  Connect Google Drive
                </Button>
              </div>
            </>
          ) : (
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex gap-2">
                <Button variant="primary" disabled={busy} onClick={handleUpload}>
                  <CloudArrowUp size={15} />
                  PQ Backup Now (.pqbak)
                </Button>
                <Button variant="secondary" disabled={busy} onClick={() => handleRestore()}>
                  <CloudArrowDown size={15} />
                  Restore Latest
                </Button>
              </div>
              <Button
                size="sm"
                variant="ghost"
                onClick={() =>
                  callIpc("sync_disconnect")
                    .then(loadStatus)
                    .catch((err) => setError(parseIpcError(err).message))
                }
              >
                Disconnect
              </Button>
            </div>
          )}
        </div>

        {/* Auto-Sync Config */}
        <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] px-4 py-3 flex flex-wrap items-center justify-between gap-4">
          <label className="flex items-center gap-2 text-[13px] text-[var(--text-primary)] cursor-pointer">
            <input
              type="checkbox"
              checked={autoEnabled}
              onChange={(e) => handleSaveAuto(e.target.checked, intervalMins)}
              className="accent-[var(--accent-primary)]"
            />
            Periodic Auto-Sync Interval
          </label>
          <div className="flex items-center gap-2 text-[12px]">
            <input
              type="number"
              min={5}
              max={120}
              value={intervalMins}
              onChange={(e) => setIntervalMins(Number(e.target.value))}
              className="w-20 rounded-[6px] bg-[var(--bg-canvas)] border border-[var(--border-hairline)] px-2.5 py-1 font-secret text-center"
            />
            <span className="text-[var(--text-secondary)]">minutes (5–120)</span>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => handleSaveAuto(autoEnabled, intervalMins)}
            >
              Save Schedule
            </Button>
          </div>
        </div>

        {/* Cloud Files */}
        {files.length > 0 && (
          <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] overflow-hidden">
            <div className="px-4 py-2.5 border-b border-[var(--border-hairline)] text-[13px] font-semibold">
              Drive App Folder Files
            </div>
            <div className="divide-y divide-[var(--border-hairline)]">
              {files.map((f) => (
                <div key={f.id} className="flex items-center justify-between px-4 py-2.5 text-[12.5px]">
                  <div>
                    <span className="font-secret text-[var(--text-primary)]">{f.name}</span>
                    {f.modifiedTime && (
                      <span className="ml-2 text-[11px] text-[var(--text-muted)]">
                        {f.modifiedTime}
                      </span>
                    )}
                  </div>
                  <div className="flex gap-1.5">
                    <Button size="sm" variant="secondary" onClick={() => handleRestore(f.name)}>
                      Restore
                    </Button>
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() =>
                        callIpc("sync_delete_file", { fileName: f.name })
                          .then(loadStatus)
                          .catch((err) => setError(parseIpcError(err).message))
                      }
                    >
                      <Trash size={14} />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Activity Log */}
        <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] overflow-hidden">
          <div className="px-4 py-2.5 border-b border-[var(--border-hairline)] text-[13px] font-semibold">
            Sync Activity Log
          </div>
          <div className="max-h-[200px] overflow-y-auto divide-y divide-[var(--border-hairline)]">
            {status?.activity.length ? (
              status.activity
                .slice()
                .reverse()
                .map((a, idx) => (
                  <div key={idx} className="px-4 py-2 flex items-center justify-between text-[12px]">
                    <div className="flex items-center gap-2">
                      <Badge tone={a.success ? "emerald" : "danger"}>{a.action}</Badge>
                      <span className="text-[var(--text-primary)]">{a.detail}</span>
                    </div>
                    <span className="text-[11px] text-[var(--text-muted)] font-secret">
                      {a.timestamp.slice(11, 19)}
                    </span>
                  </div>
                ))
            ) : (
              <div className="p-4 text-[12px] text-[var(--text-muted)]">No sync events yet.</div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
