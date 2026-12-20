import React, { useEffect, useState } from "react";
import { ArrowSquareOut, ArrowsClockwise, CheckCircle, DownloadSimple, ShieldCheck } from "@phosphor-icons/react";
import { Badge, Button } from "../../components/UiPrimitives";
import {
  callIpc,
  parseIpcError,
  subscribeEvent,
  type UpdateCheckResult,
  type UpdateProgressEvent,
} from "../../lib/ipc";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const UpdatePanel: React.FC = () => {
  const [currentVersion, setCurrentVersion] = useState<string>("2.0.0");
  const [result, setResult] = useState<UpdateCheckResult | null>(null);
  const [checking, setChecking] = useState(false);
  const [installing, setInstalling] = useState(false);
  const [progress, setProgress] = useState<UpdateProgressEvent | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    callIpc<string>("updater_current_version")
      .then((v) => setCurrentVersion(v))
      .catch(() => {});

    let active = true;
    let unsub: (() => void) | null = null;
    subscribeEvent<UpdateProgressEvent>("updater-progress", (ev) => {
      if (active) setProgress(ev);
    })
      .then((fn) => {
        if (active) unsub = fn;
        else fn();
      })
      .catch(() => {});

    return () => {
      active = false;
      unsub?.();
    };
  }, []);

  const handleCheck = async () => {
    if (checking || installing) return;
    setChecking(true);
    setError(null);
    setProgress(null);
    try {
      const res = await callIpc<UpdateCheckResult>("updater_check");
      setResult(res);
      setCurrentVersion(res.current_version);
    } catch (e) {
      setError(parseIpcError(e).message);
    } finally {
      setChecking(false);
    }
  };

  const handleInstall = async () => {
    if (installing || !result?.available) return;
    setInstalling(true);
    setError(null);
    setProgress({ phase: "downloading", downloaded: 0, total: null, percent: 0 });
    try {
      await callIpc("updater_install");
    } catch (e) {
      setError(parseIpcError(e).message);
      setInstalling(false);
      setProgress(null);
    }
  };

  return (
    <div className="rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-0.5">
          <div className="flex items-center gap-2">
            <ShieldCheck size={17} className="text-[var(--accent-primary)]" />
            <h3 className="text-[14.5px] font-semibold text-[var(--text-primary)]">
              Software Updates (Signed GitHub Releases)
            </h3>
            <Badge tone="neutral">v{currentVersion}</Badge>
          </div>
          <p className="text-[12px] text-[var(--text-secondary)]">
            Zero-telemetry HTTPS check. Every update is Ed25519 signature-verified before your
            vault locks and updates in place without touching your data.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Button
            size="sm"
            variant="secondary"
            disabled={checking || installing}
            onClick={handleCheck}
          >
            <ArrowsClockwise size={14} className={checking ? "animate-spin" : ""} />
            {checking ? "Checking…" : "Check for Updates"}
          </Button>
          {result?.available && (
            <Button
              size="sm"
              variant="primary"
              disabled={installing}
              onClick={handleInstall}
            >
              <DownloadSimple size={14} />
              {installing ? "Updating…" : `Lock & Update to v${result.latest_version}`}
            </Button>
          )}
        </div>
      </div>

      {error && (
        <div className="rounded-[6px] border border-red-500/25 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)] break-words">
          {error}
        </div>
      )}

      {result && !result.available && !error && (
        <div className="flex items-center gap-2 rounded-[6px] border border-emerald-500/25 bg-emerald-500/10 px-3 py-2 text-[12px] text-[var(--accent-primary)]">
          <CheckCircle size={15} />
          <span>NullKey v{result.current_version} is up to date.</span>
        </div>
      )}

      {result?.available && (
        <div className="rounded-[8px] border border-emerald-500/35 bg-[var(--bg-canvas)] p-3.5 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Badge tone="emerald">Update Available</Badge>
              <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                v{result.current_version} → v{result.latest_version}
              </span>
            </div>
            {result.pub_date && (
              <span className="font-secret text-[11px] text-[var(--text-muted)]">
                {result.pub_date}
              </span>
            )}
          </div>
          {result.notes && (
            <pre className="max-h-[140px] overflow-auto whitespace-pre-wrap break-words rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-2.5 text-[11.5px] font-sans text-[var(--text-secondary)]">
              {result.notes}
            </pre>
          )}
        </div>
      )}

      {progress && installing && (
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11.5px] text-[var(--text-secondary)]">
            <span className="capitalize">
              {progress.phase === "downloading"
                ? `Downloading signed installer (${formatBytes(progress.downloaded)}${
                    progress.total ? ` / ${formatBytes(progress.total)}` : ""
                  })…`
                : progress.phase === "verifying"
                  ? "Verifying Ed25519 signature…"
                  : "Vault locked — applying in-place update & restarting…"}
            </span>
            {progress.percent !== null && (
              <span className="font-secret text-[var(--text-primary)]">{progress.percent}%</span>
            )}
          </div>
          <div className="h-1.5 w-full rounded-full bg-[var(--bg-canvas)] overflow-hidden">
            <div
              className="h-full bg-[var(--accent-primary)] transition-all duration-200"
              style={{ width: `${progress.percent ?? 100}%` }}
            />
          </div>
        </div>
      )}

      <div className="flex items-center justify-between gap-2 text-[11px] text-[var(--text-muted)]">
        <span className="font-secret truncate">
          Source: github.com/ocean-master0/NullKey/releases/latest
        </span>
        <span className="inline-flex items-center gap-1 shrink-0">
          <ArrowSquareOut size={12} />
          Ed25519 signed
        </span>
      </div>
    </div>
  );
};
