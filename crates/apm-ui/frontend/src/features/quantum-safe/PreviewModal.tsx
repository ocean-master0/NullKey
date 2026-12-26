import React, { useEffect, useState } from "react";
import { Copy, Export, Lock, ShieldCheck, X } from "@phosphor-icons/react";
import { Badge, Button } from "../../components/UiPrimitives";
import {
  callIpc,
  parseIpcError,
  type SafeBinaryPeek,
  type SafeEntry,
  type SafePreviewTokenView,
  type SafeTextPreview,
} from "../../lib/ipc";
import { canTextPreviewEntry, formatSafeBytes } from "./safeHelpers";

interface PreviewModalProps {
  safeId: string;
  entry: SafeEntry | null;
  onClose: () => void;
  onExportOne: (entry: SafeEntry) => void;
  onLockSafe: () => void;
  onToggleNoCopy?: (entry: SafeEntry, nextNoCopy: boolean) => void;
}

export const PreviewModal: React.FC<PreviewModalProps> = ({
  safeId,
  entry,
  onClose,
  onExportOne,
  onLockSafe,
  onToggleNoCopy,
}) => {
  const [tokenView, setTokenView] = useState<SafePreviewTokenView | null>(null);
  const [textView, setTextView] = useState<SafeTextPreview | null>(null);
  const [hexPeek, setHexPeek] = useState<SafeBinaryPeek | null>(null);
  const [mediaFailed, setMediaFailed] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!entry) return;
    let active = true;
    let issuedToken: string | null = null;
    setTokenView(null);
    setTextView(null);
    setHexPeek(null);
    setMediaFailed(false);
    setErr(null);
    setCopied(false);

    const load = async () => {
      try {
        if (canTextPreviewEntry(entry)) {
          const tv = await callIpc<SafeTextPreview>("qsafe_preview_text", {
            safeId,
            entryId: entry.id,
          });
          if (active) setTextView(tv);
        } else if (
          entry.category === "video" ||
          entry.category === "audio" ||
          entry.category === "image" ||
          entry.category === "pdf"
        ) {
          const tok = await callIpc<SafePreviewTokenView>("qsafe_preview_issue_token", {
            safeId,
            entryId: entry.id,
          });
          issuedToken = tok.token;
          if (active) setTokenView(tok);
          else callIpc("qsafe_preview_revoke_token", { token: tok.token }).catch(() => {});
        } else {
          const hp = await callIpc<SafeBinaryPeek>("qsafe_preview_hex", {
            safeId,
            entryId: entry.id,
          });
          if (active) setHexPeek(hp);
        }
      } catch (e) {
        if (active) setErr(parseIpcError(e).message);
      }
    };
    load();

    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") onClose();
      if (entry.no_copy && (ev.ctrlKey || ev.metaKey) && ["c", "s", "p"].includes(ev.key.toLowerCase())) {
        ev.preventDefault();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      active = false;
      window.removeEventListener("keydown", onKey);
      if (issuedToken) {
        callIpc("qsafe_preview_revoke_token", { token: issuedToken }).catch(() => {});
      }
    };
  }, [safeId, entry?.id]);

  const copyTimerRef = React.useRef<number | null>(null);
  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  if (!entry) return null;

  const handleCopyText = async () => {
    if (!textView || entry.no_copy) return;
    setErr(null);
    try {
      await callIpc("security_copy_secret", {
        secret: textView.content,
        label: entry.name,
      });
      setCopied(true);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopied(false);
        copyTimerRef.current = null;
      }, 1800);
    } catch (e) {
      setErr(String(e));
    }
  };

  return (
    <div
      className={`fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4 ${
        entry.no_copy ? "select-none" : ""
      }`}
      onContextMenu={entry.no_copy ? (e) => e.preventDefault() : undefined}
    >
      <div className="w-full max-w-5xl max-h-[90vh] flex flex-col rounded-[14px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] shadow-2xl overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <ShieldCheck size={17} className="text-[var(--accent-primary)] shrink-0" />
            <span className="font-medium text-[13.5px] text-[var(--text-primary)] truncate">
              {entry.name}
            </span>
            <Badge tone="neutral">{formatSafeBytes(entry.plain_size)}</Badge>
            {entry.no_copy && <Badge tone="warning">No-Copy Shield</Badge>}
          </div>

          <div className="flex items-center gap-2">
            {onToggleNoCopy && (
              <Button
                size="sm"
                variant="secondary"
                onClick={() => onToggleNoCopy(entry, !entry.no_copy)}
              >
                <ShieldCheck size={14} />
                {entry.no_copy ? "No-Copy: ON" : "No-Copy: OFF"}
              </Button>
            )}
            {textView && !entry.no_copy && (
              <Button size="sm" variant="secondary" onClick={handleCopyText}>
                <Copy size={14} />
                {copied ? "Copied (30s)" : "Shielded Copy"}
              </Button>
            )}
            <Button size="sm" variant="secondary" onClick={() => onExportOne(entry)}>
              <Export size={14} />
              Decrypt &amp; Export
            </Button>
            <Button size="sm" variant="ghost" onClick={onLockSafe}>
              <Lock size={14} />
              Lock Safe
            </Button>
            <button
              type="button"
              onClick={onClose}
              className="p-1.5 rounded text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
              aria-label="Close preview"
            >
              <X size={16} />
            </button>
          </div>
        </div>

        <div className="flex-1 min-h-[320px] overflow-auto bg-black/40 p-4 flex items-center justify-center">
          {err && (
            <div className="rounded-[8px] border border-red-500/35 bg-red-500/10 px-4 py-3 text-[13px] text-[var(--danger)]">
              {err}
            </div>
          )}

          {!err && tokenView && entry.category === "video" && !mediaFailed && (
            <video
              controls
              controlsList={entry.no_copy ? "nodownload" : undefined}
              src={tokenView.url}
              onError={() => setMediaFailed(true)}
              className="max-h-[72vh] w-full rounded-[8px] bg-black"
            />
          )}

          {!err && tokenView && entry.category === "audio" && !mediaFailed && (
            <div className="w-full max-w-md rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-6 space-y-4 text-center">
              <div className="text-[14px] font-medium text-[var(--text-primary)] truncate">
                {entry.name}
              </div>
              <audio
                controls
                controlsList={entry.no_copy ? "nodownload" : undefined}
                src={tokenView.url}
                onError={() => setMediaFailed(true)}
                className="w-full"
              />
            </div>
          )}

          {!err && mediaFailed && (
            <div className="text-center space-y-3 max-w-md p-6 rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-surface)]">
              <p className="text-[13px] text-[var(--text-primary)]">
                In-app preview codec is not supported for this media file by WebView2.
              </p>
              <Button variant="primary" onClick={() => onExportOne(entry)}>
                <Export size={14} />
                Decrypt &amp; Export to View
              </Button>
            </div>
          )}

          {!err && tokenView && entry.category === "image" && (
            <img
              src={tokenView.url}
              alt={entry.name}
              draggable={!entry.no_copy}
              className="max-h-[72vh] max-w-full object-contain rounded-[6px]"
            />
          )}

          {!err && tokenView && entry.category === "pdf" && (
            <iframe
              title={entry.name}
              src={tokenView.url}
              sandbox="allow-same-origin"
              className="w-full h-[72vh] rounded-[6px] bg-white"
            />
          )}

          {!err && textView && (
            <div className="w-full h-[70vh] flex flex-col gap-2">
              {textView.truncated && (
                <div className="text-[11.5px] text-[var(--warning)]">
                  Preview capped at 2 MB — export to inspect the full file.
                </div>
              )}
              <pre
                className={`flex-1 overflow-auto rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-4 font-secret text-[12px] text-[var(--text-primary)] whitespace-pre-wrap break-words ${
                  entry.no_copy ? "select-none" : "selectable"
                }`}
              >
                {textView.content}
              </pre>
            </div>
          )}

          {!err && hexPeek && (
            <div className="w-full max-w-3xl rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-5 space-y-3">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[12px]">
                <div>
                  <span className="text-[var(--text-muted)]">Type:</span>{" "}
                  <span className="font-secret text-[var(--text-primary)]">{hexPeek.content_type}</span>
                </div>
                <div>
                  <span className="text-[var(--text-muted)]">Size:</span>{" "}
                  <span className="font-secret text-[var(--text-primary)]">
                    {formatSafeBytes(hexPeek.plain_size)}
                  </span>
                </div>
                <div className="sm:col-span-2 break-all">
                  <span className="text-[var(--text-muted)]">SHA-256:</span>{" "}
                  <span className="font-secret text-[11px] text-[var(--text-primary)]">
                    {hexPeek.sha256_hex}
                  </span>
                </div>
              </div>
              <pre className="max-h-[340px] overflow-auto rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-3 font-secret text-[11px] text-[var(--text-secondary)]">
                {hexPeek.hex_preview || "(Empty file)"}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
