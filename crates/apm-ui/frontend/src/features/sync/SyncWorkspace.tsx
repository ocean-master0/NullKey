import React, { useEffect, useState } from "react";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import { CloudArrowDown, CloudArrowUp, CloudCheck, PlugsConnected, Trash } from "@phosphor-icons/react";
import { Badge, Button, FieldLabel, TextInput } from "../../components/UiPrimitives";
import { callIpc, parseIpcError, type CloudFileInfo, type SyncStatusView } from "../../lib/ipc";

export const SyncWorkspace: React.FC = () => {
  const [status, setStatus] = useState<SyncStatusView | null>(null);
  const [files, setFiles] = useState<CloudFileInfo[]>([]);
  const [credsPath, setCredsPath] = useState("");
  const [intervalMins, setIntervalMins] = useState(30);
  const [autoEnabled, setAutoEnabled] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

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
  }, []);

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
