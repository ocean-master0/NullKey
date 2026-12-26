import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  Check,
  CheckCircle,
  Copy,
  Cpu,
  DownloadSimple,
  FolderOpen,
  HardDrive,
  PaperPlaneRight,
  Robot,
  ShieldCheck,
  Sparkle,
  Trash,
  User,
  X,
  XCircle,
} from "@phosphor-icons/react";
import { open } from "@tauri-apps/plugin-dialog";
import { Badge, Button, FieldLabel, TextInput } from "../../components/UiPrimitives";
import {
  callIpc,
  parseIpcError,
  subscribeEvent,
  type AiStatusView,
  type ComputePreference,
  type DomainRiskReport,
  type DownloadProgress,
  type LocalDiskSpaceInfo,
  type LocalModelSpecView,
  type LocalModelStatus,
  type PasswordAnalysisReport,
  type PasswordSuggestionItem,
  type SecurityAuditReport,
} from "../../lib/ipc";

type AiTab = "chat" | "analyze" | "suggest" | "audit" | "model";

const STARTER_PROMPTS = [
  "Generate a strong password between 20–24 characters (@#$%&!)",
  "Hamko ek strong password do",
  "How does NullKey protect my vault keys?",
  "How should I rotate weak or reused logins?",
];

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(0)} KB`;
  }
  return `${bytes} B`;
}

/**
 * Safely renders assistant text into clean React typography without raw Markdown symbols
 * (`**`, `*`, `-` bullet clutter, `#` headings, or backticks).
 */
function renderInlineSegments(text: string): React.ReactNode[] {
  const cleaned = text.replace(/\s+-\s+/g, " — ");
  const parts = cleaned.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return parts.map((segment, idx) => {
    if (segment.startsWith("**") && segment.endsWith("**") && segment.length > 4) {
      return (
        <strong key={idx} className="font-semibold text-[var(--text-primary)]">
          {segment.slice(2, -2)}
        </strong>
      );
    }
    if (segment.startsWith("`") && segment.endsWith("`") && segment.length > 2) {
      return (
        <code
          key={idx}
          className="font-secret text-[12px] px-1.5 py-0.5 rounded-[4px] bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
        >
          {segment.slice(1, -1)}
        </code>
      );
    }
    // Strip any leftover unmatched formatting markers cleanly
    const plain = segment.replace(/\*\*/g, "").replace(/`/g, "");
    // Bold leading "Label: value" if it starts cleanly on the line
    const labelMatch = idx === 0 ? /^([A-Za-z0-9 /&()-]{2,32}:)\s+(.*)$/.exec(plain) : null;
    if (labelMatch) {
      return (
        <React.Fragment key={idx}>
          <strong className="font-semibold text-[var(--text-primary)]">{labelMatch[1]}</strong>{" "}
          {labelMatch[2]}
        </React.Fragment>
      );
    }
    return <React.Fragment key={idx}>{plain}</React.Fragment>;
  });
}

const FormattedAiMessage: React.FC<{ content: string }> = ({ content }) => {
  const rawLines = content
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l, i, arr) => l.length > 0 || (i > 0 && arr[i - 1].length > 0));

  return (
    <div className="space-y-2 text-[13.5px] leading-relaxed text-[var(--text-primary)]">
      {rawLines.map((line, idx) => {
        if (!line) {
          return <div key={idx} className="h-1" />;
        }

        // Heading lines (e.g. "### Summary") -> styled clean section title
        if (/^#{1,6}\s+/.test(line)) {
          const title = line.replace(/^#{1,6}\s+/, "");
          return (
            <div key={idx} className="font-semibold text-[13.5px] text-[var(--text-primary)] pt-1">
              {renderInlineSegments(title)}
            </div>
          );
        }

        // Numbered items ("1. Step") -> clean numbered row
        const numMatch = /^(\d+)[.)]\s+(.*)$/.exec(line);
        if (numMatch) {
          return (
            <div key={idx} className="flex items-start gap-2.5 pl-0.5">
              <span className="shrink-0 mt-0.5 inline-flex items-center justify-center w-5 h-5 rounded-full bg-[var(--bg-selected)] text-[var(--accent-primary)] text-[11px] font-semibold">
                {numMatch[1]}
              </span>
              <span className="flex-1">{renderInlineSegments(numMatch[2])}</span>
            </div>
          );
        }

        // Bullet lines ("• ", "* ", "- ") -> clean accent dot without raw * or -
        const bulletMatch = /^(?:•|\*|-)\s+(.*)$/.exec(line);
        if (bulletMatch) {
          return (
            <div key={idx} className="flex items-start gap-2.5 pl-1">
              <span className="shrink-0 mt-2 w-1.5 h-1.5 rounded-full bg-[var(--accent-primary)]" />
              <span className="flex-1">{renderInlineSegments(bulletMatch[1])}</span>
            </div>
          );
        }

        return <p key={idx}>{renderInlineSegments(line)}</p>;
      })}
    </div>
  );
};

export const AiWorkspace: React.FC = () => {
  const [tab, setTab] = useState<AiTab>("chat");
  const [status, setStatus] = useState<AiStatusView | null>(null);
  const [catalog, setCatalog] = useState<LocalModelSpecView[]>([]);
  const [diskInfo, setDiskInfo] = useState<LocalDiskSpaceInfo | null>(null);
  const [customDirInput, setCustomDirInput] = useState("");
  const [downloadProgress, setDownloadProgress] = useState<DownloadProgress | null>(null);
  const [modelNotice, setModelNotice] = useState<string | null>(null);

  const [messages, setMessages] = useState<{ role: "user" | "assistant"; content: string }[]>([]);
  const [chatInput, setChatInput] = useState("");
  const [chatBusy, setChatBusy] = useState(false);
  const [copiedMsgIdx, setCopiedMsgIdx] = useState<number | null>(null);
  const messagesEndRef = useRef<HTMLDivElement | null>(null);

  const [analyzePwd, setAnalyzePwd] = useState("");
  const [checkBreach, setCheckBreach] = useState(true);
  const [analyzeBusy, setAnalyzeBusy] = useState(false);
  const [analysis, setAnalysis] = useState<PasswordAnalysisReport | null>(null);

  const [suggestContext, setSuggestContext] = useState("");
  const [suggestLen, setSuggestLen] = useState(20);
  const [suggestBusy, setSuggestBusy] = useState(false);
  const [suggestions, setSuggestions] = useState<PasswordSuggestionItem[]>([]);

  const [audit, setAudit] = useState<SecurityAuditReport | null>(null);
  const [auditBusy, setAuditBusy] = useState(false);
  const [urlInput, setUrlInput] = useState("");
  const [urlIncludeAi, setUrlIncludeAi] = useState(true);
  const [urlBusy, setUrlBusy] = useState(false);
  const [urlReport, setUrlReport] = useState<DomainRiskReport | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refreshAiState = useCallback(async () => {
    try {
      const [st, cat] = await Promise.all([
        callIpc<AiStatusView>("ai_status"),
        callIpc<LocalModelSpecView[]>("ai_local_catalog"),
      ]);
      setStatus(st);
      setCatalog(cat);
      setCustomDirInput(st.local_model.model_dir);
      const disk = await callIpc<LocalDiskSpaceInfo>("ai_local_disk_space", {
        dir: st.local_model.model_dir,
      });
      setDiskInfo(disk);
    } catch {
      // Ignore background refresh error
    }
  }, []);

  useEffect(() => {
    refreshAiState();

    let active = true;
    let unlistenProgress: (() => void) | undefined;
    let unlistenStatus: (() => void) | undefined;

    subscribeEvent<DownloadProgress>("ai-model-download-progress", (prog) => {
      if (!active) return;
      if (prog.stage === "completed") {
        setDownloadProgress(null);
        setModelNotice("Gemma 3 model downloaded and SHA-256 verified.");
        refreshAiState();
      } else if (prog.stage === "failed") {
        setDownloadProgress(null);
        if (prog.error) {
          setError(prog.error);
        }
        refreshAiState();
      } else if (prog.stage === "cancelled") {
        setDownloadProgress(null);
        setModelNotice("Model download cancelled.");
        refreshAiState();
      } else {
        setDownloadProgress(prog);
      }
    })
      .then((fn) => {
        if (active) {
          unlistenProgress = fn;
        } else {
          fn();
        }
      })
      .catch(() => {});

    subscribeEvent<void>("ai-model-status-changed", () => {
      if (active) refreshAiState();
    })
      .then((fn) => {
        if (active) {
          unlistenStatus = fn;
        } else {
          fn();
        }
      })
      .catch(() => {});

    return () => {
      active = false;
      unlistenProgress?.();
      unlistenStatus?.();
    };
  }, [refreshAiState]);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, chatBusy]);

  const submitPromptText = async (rawPrompt: string) => {
    const msg = rawPrompt.trim();
    if (!msg || chatBusy) return;
    setChatInput("");
    setMessages((prev) => [...prev, { role: "user", content: msg }]);
    setChatBusy(true);
    setError(null);
    try {
      const reply = await callIpc<string | null>("ai_chat", { message: msg });
      if (reply && reply.trim()) {
        setMessages((prev) => [...prev, { role: "assistant", content: reply }]);
      } else {
        setMessages((prev) => [
          ...prev,
          {
            role: "assistant",
            content: "No response was returned by the local AI model. Please try rephrasing or verify the model status in the Local Model tab.",
          },
        ]);
      }
      refreshAiState();
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      setChatBusy(false);
    }
  };

  const sendChat = (e: React.FormEvent) => {
    e.preventDefault();
    void submitPromptText(chatInput);
  };

  const copyMessage = async (idx: number, content: string) => {
    try {
      await callIpc("security_copy_secret", {
        secret: content,
        label: "AI Assistant Response",
      });
      setCopiedMsgIdx(idx);
      setTimeout(() => {
        setCopiedMsgIdx((cur) => (cur === idx ? null : cur));
      }, 1800);
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const applyCustomDirectory = async (dirPath: string, modelId?: string) => {
    setError(null);
    setModelNotice(null);
    try {
      const next = await callIpc<LocalModelStatus>("ai_local_set_dir", {
        modelDir: dirPath,
        modelId: modelId ?? null,
      });
      setCustomDirInput(next.model_dir);
      setModelNotice(`Model storage folder set to: ${next.model_dir}`);
      await refreshAiState();
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const handleBrowseFolder = async () => {
    setError(null);
    try {
      const chosen = await open({
        directory: true,
        multiple: false,
        defaultPath: status?.local_model.model_dir,
        title: "Choose Folder for NullKey Local AI Model (C: or D: Drive)",
      });
      if (typeof chosen === "string" && chosen.trim()) {
        await applyCustomDirectory(chosen);
      }
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const handleResetDefaultDir = async () => {
    setError(null);
    setModelNotice(null);
    try {
      const next = await callIpc<LocalModelStatus>("ai_local_reset_default_dir", {
        modelId: null,
      });
      setCustomDirInput(next.model_dir);
      setModelNotice(`Reset storage folder to default: ${next.model_dir}`);
      await refreshAiState();
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const handleDownloadModel = async (modelId: string) => {
    setError(null);
    setModelNotice(null);
    try {
      await callIpc<boolean>("ai_local_download_model", {
        modelId,
        targetDir: customDirInput.trim() || status?.local_model.model_dir || null,
      });
      await refreshAiState();
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const handleCancelDownload = async () => {
    try {
      await callIpc<boolean>("ai_local_cancel_download");
      await refreshAiState();
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const handleUnloadRam = async () => {
    setError(null);
    try {
      await callIpc<LocalModelStatus>("ai_local_unload_model");
      setModelNotice("Local Gemma 3 weights unloaded from RAM. Disk files kept intact.");
      await refreshAiState();
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const handleSetComputePref = async (pref: ComputePreference) => {
    setError(null);
    setModelNotice(null);
    try {
      const next = await callIpc<LocalModelStatus>("ai_local_set_compute_pref", {
        preference: pref,
      });
      setModelNotice(
        pref === "auto"
          ? `Compute mode set to Auto (${next.active_device.toUpperCase()}).`
          : "Compute mode set to CPU.",
      );
      await refreshAiState();
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const handleDeleteModel = async (modelId: string) => {
    setError(null);
    setModelNotice(null);
    try {
      await callIpc<LocalModelStatus>("ai_local_delete_model", { modelId });
      setDownloadProgress(null);
      setModelNotice("Model files deleted from disk cleanly.");
      await refreshAiState();
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const localModel = status?.local_model;

  return (
    <div className="h-full flex flex-col bg-[var(--bg-canvas)] min-h-0">
      <div className="px-6 py-4 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-3 bg-[var(--bg-surface)]">
        <div className="flex items-center gap-2.5">
          <Robot size={19} className="text-[var(--accent-primary)]" />
          <div>
            <h2 className="text-[15px] font-semibold text-[var(--text-primary)]">
              AI Security Assistant
            </h2>
            <p className="text-[11.5px] text-[var(--text-secondary)]">
              {status ? `${status.provider} · ${status.model}` : "Checking AI engine…"}
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {localModel?.loaded_in_memory && (
            <Button size="sm" variant="ghost" onClick={handleUnloadRam}>
              <Cpu size={14} />
              Unload RAM
            </Button>
          )}
          <Button size="sm" variant="secondary" onClick={() => setTab("model")}>
            <HardDrive size={14} />
            {localModel?.installed ? "Local Gemma 3 Ready" : "Local AI Setup (C: / D:)"}
          </Button>
          <Badge tone={status?.available ? "emerald" : "neutral"}>
            {localModel?.loaded_in_memory
              ? "Gemma 3 Loaded (RAM)"
              : localModel?.installed
                ? "Gemma 3 Ready (Pure Rust)"
                : status?.available
                  ? "Online (ML-KEM-1024 + TLS)"
                  : "Offline Deterministic"}
          </Badge>
        </div>
      </div>

      {/* Sub-navigation Tabs */}
      <div className="px-6 pt-3 border-b border-[var(--border-hairline)] flex flex-wrap gap-1 bg-[var(--bg-surface)]">
        {[
          ["chat", "Security Chat"],
          ["analyze", "Analyze Password"],
          ["suggest", "Smart Suggestions"],
          ["audit", "Vault Security Audit"],
          ["model", "Local Model (C: / D:)"],
        ].map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id as AiTab)}
            className={`px-3 py-2 text-[12.5px] font-medium border-b-2 cursor-pointer transition-colors ${
              tab === id
                ? "border-[var(--accent-primary)] text-[var(--text-primary)]"
                : "border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {error && (
        <div className="mx-6 mt-3 rounded-[6px] border border-red-500/25 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)] flex items-center justify-between gap-2">
          <span>{error}</span>
          <button
            type="button"
            onClick={() => setError(null)}
            className="opacity-70 hover:opacity-100 cursor-pointer"
            aria-label="Dismiss error"
          >
            <X size={14} />
          </button>
        </div>
      )}
      {modelNotice && (
        <div className="mx-6 mt-3 rounded-[6px] border border-emerald-500/25 bg-emerald-500/10 px-3 py-2 text-[12px] text-[var(--accent-primary)] selectable flex items-center justify-between gap-2">
          <span>{modelNotice}</span>
          <button
            type="button"
            onClick={() => setModelNotice(null)}
            className="opacity-70 hover:opacity-100 cursor-pointer"
            aria-label="Dismiss notice"
          >
            <X size={14} />
          </button>
        </div>
      )}

      <div className="flex-1 overflow-y-auto px-7 py-5 min-h-0">
        {tab === "chat" && (
          <div className="w-full h-full flex flex-col gap-3 min-h-0">
            {!localModel?.installed && !status?.available && (
              <div className="rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-4 py-3 flex flex-wrap items-center justify-between gap-3">
                <div className="text-[12.5px] text-[var(--text-secondary)]">
                  Running on built-in offline heuristics (no model downloaded). Want optional local
                  <strong className="text-[var(--text-primary)]"> Google Gemma 3</strong> saved on
                  your chosen <strong className="text-[var(--text-primary)]">C: or D:</strong> drive?
                </div>
                <Button size="sm" variant="primary" onClick={() => setTab("model")}>
                  <DownloadSimple size={14} />
                  Choose Folder & Download
                </Button>
              </div>
            )}

            <div className="flex-1 rounded-[10px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-4 overflow-y-auto flex flex-col gap-3.5 min-h-[260px]">
              {messages.length === 0 && !chatBusy ? (
                <div className="my-auto mx-auto max-w-xl text-center space-y-4 py-6">
                  <div className="inline-flex items-center justify-center w-11 h-11 rounded-full bg-[var(--bg-selected)] text-[var(--accent-primary)]">
                    <Robot size={22} />
                  </div>
                  <div className="space-y-1">
                    <h3 className="text-[14.5px] font-semibold text-[var(--text-primary)]">
                      NullKey Security Chat
                    </h3>
                    <p className="text-[12.5px] text-[var(--text-secondary)]">
                      Ask about threat modeling, Master Password hygiene, TOTP 2FA, or rotation
                      plans. Raw passwords and vault keys stay strictly encrypted.
                    </p>
                  </div>
                  <div className="flex flex-wrap justify-center gap-2">
                    {STARTER_PROMPTS.map((q) => (
                      <button
                        key={q}
                        type="button"
                        onClick={() => void submitPromptText(q)}
                        className="px-3 py-1.5 rounded-full text-[12px] bg-[var(--bg-elevated)] hover:bg-[var(--bg-selected)] border border-[var(--border-hairline)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors cursor-pointer"
                      >
                        {q}
                      </button>
                    ))}
                  </div>
                </div>
              ) : (
                <>
                  {messages.map((m, i) => (
                    <div
                      key={i}
                      className={`flex flex-col gap-1 max-w-[85%] ${
                        m.role === "user" ? "self-end items-end" : "self-start items-start"
                      }`}
                    >
                      <div className="flex items-center gap-2 px-1 text-[11px] font-medium text-[var(--text-muted)]">
                        {m.role === "user" ? (
                          <>
                            <span>You</span>
                            <User size={12} />
                          </>
                        ) : (
                          <>
                            <Robot size={12} className="text-[var(--accent-primary)]" />
                            <span>NullKey AI</span>
                            <button
                              type="button"
                              onClick={() => void copyMessage(i, m.content)}
                              className="inline-flex items-center gap-1 ml-1 px-1.5 py-0.5 rounded bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] cursor-pointer transition-colors"
                              title="Copy reply"
                            >
                              {copiedMsgIdx === i ? (
                                <>
                                  <Check size={11} className="text-[var(--accent-primary)]" />
                                  <span>Copied</span>
                                </>
                              ) : (
                                <>
                                  <Copy size={11} />
                                  <span>Copy</span>
                                </>
                              )}
                            </button>
                          </>
                        )}
                      </div>
                      <div
                        className={`rounded-[10px] px-4 py-3 selectable ${
                          m.role === "user"
                            ? "bg-[var(--bg-selected)] border border-emerald-500/25 text-[13.5px] text-[var(--text-primary)] whitespace-pre-wrap"
                            : "bg-[var(--bg-canvas)] border border-[var(--border-hairline)]"
                        }`}
                      >
                        {m.role === "assistant" ? (
                          <FormattedAiMessage content={m.content} />
                        ) : (
                          m.content
                        )}
                      </div>
                    </div>
                  ))}
                  {chatBusy && (
                    <div className="self-start flex flex-col gap-1 max-w-[75%]">
                      <div className="flex items-center gap-1.5 px-1 text-[11px] font-medium text-[var(--text-muted)]">
                        <Robot size={12} className="text-[var(--accent-primary)]" />
                        <span>NullKey AI</span>
                      </div>
                      <div className="rounded-[10px] px-4 py-3 bg-[var(--bg-canvas)] border border-[var(--border-hairline)] flex items-center gap-2 text-[12.5px] text-[var(--text-secondary)]">
                        <span className="inline-flex gap-1">
                          <span className="w-1.5 h-1.5 rounded-full bg-[var(--accent-primary)] animate-pulse" />
                          <span className="w-1.5 h-1.5 rounded-full bg-[var(--accent-primary)] animate-pulse [animation-delay:150ms]" />
                          <span className="w-1.5 h-1.5 rounded-full bg-[var(--accent-primary)] animate-pulse [animation-delay:300ms]" />
                        </span>
                        <span>Thinking locally…</span>
                      </div>
                    </div>
                  )}
                  <div ref={messagesEndRef} />
                </>
              )}
            </div>
            <form onSubmit={sendChat} className="flex gap-2">
              <TextInput
                value={chatInput}
                onChange={(e) => setChatInput(e.target.value)}
                placeholder="Ask a security question… (never paste raw vault secrets)"
              />
              <Button type="submit" variant="primary" disabled={chatBusy || !chatInput.trim()}>
                <PaperPlaneRight size={15} />
                {chatBusy ? "Thinking…" : "Send"}
              </Button>
              {messages.length > 0 && (
                <Button
                  type="button"
                  variant="ghost"
                  disabled={chatBusy}
                  onClick={() =>
                    callIpc("ai_clear_chat")
                      .then(() => {
                        setMessages([]);
                        setError(null);
                      })
                      .catch((err) => setError(parseIpcError(err).message))
                  }
                >
                  Clear
                </Button>
              )}
            </form>
          </div>
        )}

        {tab === "analyze" && (
          <div className="w-full space-y-4">
            <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-4 space-y-3">
              <FieldLabel htmlFor="ai-pwd">Candidate Password (never leaves device in AI payload)</FieldLabel>
              <TextInput
                id="ai-pwd"
                type="password"
                className="font-secret"
                value={analyzePwd}
                onChange={(e) => setAnalyzePwd(e.target.value)}
                placeholder="Enter password to evaluate locally + optional HIBP range check"
              />
              <div className="flex items-center justify-between">
                <label className="flex items-center gap-2 text-[12px] text-[var(--text-secondary)]">
                  <input
                    type="checkbox"
                    checked={checkBreach}
                    onChange={(e) => setCheckBreach(e.target.checked)}
                    className="accent-[var(--accent-primary)]"
                  />
                  Include HIBP k-Anonymity check
                </label>
                <Button
                  variant="primary"
                  disabled={!analyzePwd || analyzeBusy}
                  onClick={async () => {
                    setAnalyzeBusy(true);
                    setError(null);
                    try {
                      const res = await callIpc<PasswordAnalysisReport>("ai_analyze_password", {
                        password: analyzePwd,
                        checkBreach,
                      });
                      setAnalysis(res);
                      refreshAiState();
                    } catch (err) {
                      setError(parseIpcError(err).message);
                    } finally {
                      setAnalyzeBusy(false);
                    }
                  }}
                >
                  {analyzeBusy ? "Analyzing…" : "Analyze"}
                </Button>
              </div>
            </div>
            {analysis && (
              <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-4 space-y-3">
                <div className="flex items-center gap-2">
                  <Badge tone={analysis.strength_score >= 70 ? "emerald" : "warning"}>
                    {analysis.security_level} ({analysis.strength_score}/100)
                  </Badge>
                  {analysis.breached && (
                    <Badge tone="danger">Breached ({analysis.breach_count}x)</Badge>
                  )}
                </div>
                <FormattedAiMessage content={analysis.analysis} />
                <div className="text-[12px] text-[var(--text-secondary)]">
                  Crack estimate: {analysis.estimated_crack_time}
                </div>
                {analysis.vulnerabilities.length > 0 && (
                  <ul className="list-disc pl-5 text-[12px] text-[var(--warning)] space-y-1">
                    {analysis.vulnerabilities.map((v, i) => (
                      <li key={i}>{v}</li>
                    ))}
                  </ul>
                )}
              </div>
            )}

            <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-4 space-y-3">
              <FieldLabel htmlFor="ai-url-check">
                IDN Homograph &amp; Lookalike Phishing URL Detector
              </FieldLabel>
              <TextInput
                id="ai-url-check"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="Paste URL or domain (e.g. https://paypa1.com or pаypal.com)"
              />
              <div className="flex items-center justify-between gap-2">
                <label className="flex items-center gap-2 text-[12px] text-[var(--text-secondary)]">
                  <input
                    type="checkbox"
                    checked={urlIncludeAi}
                    onChange={(e) => setUrlIncludeAi(e.target.checked)}
                    className="accent-[var(--accent-primary)]"
                  />
                  Include Local Gemma 3 explanation (domain only)
                </label>
                <Button
                  variant="secondary"
                  disabled={!urlInput.trim() || urlBusy}
                  onClick={async () => {
                    setUrlBusy(true);
                    setError(null);
                    try {
                      const rep = await callIpc<DomainRiskReport>("phishing_check_url", {
                        input: urlInput.trim(),
                        includeAi: urlIncludeAi,
                      });
                      setUrlReport(rep);
                    } catch (err) {
                      setError(parseIpcError(err).message);
                    } finally {
                      setUrlBusy(false);
                    }
                  }}
                >
                  {urlBusy ? "Scanning URL…" : "Check Domain Risk"}
                </Button>
              </div>
              {urlReport && (
                <div className="pt-2 border-t border-[var(--border-hairline)] space-y-2 text-[12px]">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge
                      tone={
                        urlReport.overall_severity === "critical"
                          ? "danger"
                          : urlReport.overall_severity === "warning"
                            ? "warning"
                            : urlReport.overall_severity === "info"
                              ? "info"
                              : "emerald"
                      }
                    >
                      {urlReport.overall_severity === "none"
                        ? "Safe / No Lookalike Detected"
                        : `Risk: ${urlReport.overall_severity.toUpperCase()}`}
                    </Badge>
                    {urlReport.punycode_host && (
                      <code className="font-secret text-[11px] text-[var(--text-muted)]">
                        {urlReport.punycode_host}
                      </code>
                    )}
                    {urlReport.similar_to && (
                      <Badge tone="warning">Resembles: {urlReport.similar_to}</Badge>
                    )}
                  </div>
                  {urlReport.findings.map((f, idx) => (
                    <div key={`${f.code}-${idx}`} className="text-[var(--text-primary)]">
                      [{f.code}] {f.message}
                    </div>
                  ))}
                  {urlReport.ai_explanation && (
                    <div className="rounded-[6px] bg-[var(--bg-canvas)] border border-[var(--border-hairline)] p-2.5 text-[var(--text-secondary)]">
                      <FormattedAiMessage content={urlReport.ai_explanation} />
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {tab === "suggest" && (
          <div className="w-full space-y-4">
            <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-4 flex flex-wrap gap-2 items-end">
              <div className="flex-1 min-w-[220px]">
                <FieldLabel htmlFor="ai-ctx">Context (optional)</FieldLabel>
                <TextInput
                  id="ai-ctx"
                  value={suggestContext}
                  onChange={(e) => setSuggestContext(e.target.value)}
                  placeholder="Work SSH, Finance login…"
                />
              </div>
              <div className="w-24">
                <FieldLabel htmlFor="ai-len">Length</FieldLabel>
                <TextInput
                  id="ai-len"
                  type="number"
                  min={12}
                  max={64}
                  value={suggestLen}
                  onChange={(e) =>
                    setSuggestLen(Math.max(12, Math.min(64, Number(e.target.value) || 12)))
                  }
                />
              </div>
              <Button
                variant="primary"
                disabled={suggestBusy}
                onClick={async () => {
                  setSuggestBusy(true);
                  setError(null);
                  try {
                    const res = await callIpc<PasswordSuggestionItem[]>("ai_suggest_passwords", {
                      context: suggestContext,
                      length: suggestLen,
                    });
                    setSuggestions(res);
                    refreshAiState();
                  } catch (err) {
                    setError(parseIpcError(err).message);
                  } finally {
                    setSuggestBusy(false);
                  }
                }}
              >
                <Sparkle size={15} />
                {suggestBusy ? "Generating…" : "Suggest"}
              </Button>
            </div>
            <div className="space-y-2">
              {suggestions.map((s, i) => (
                <div
                  key={i}
                  className="flex items-center justify-between rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] px-4 py-3"
                >
                  <div>
                    <div className="font-secret text-[13.5px] text-[var(--text-primary)] selectable">
                      {s.password}
                    </div>
                    <div className="text-[11px] text-[var(--text-secondary)]">{s.source}</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge tone="emerald">{s.strength}/100</Badge>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() =>
                        callIpc("generator_copy_raw", { password: s.password }).catch((err) =>
                          setError(parseIpcError(err).message),
                        )
                      }
                    >
                      Copy (30s)
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {tab === "audit" && (
          <div className="w-full space-y-4">
            <Button
              variant="primary"
              disabled={auditBusy}
              onClick={async () => {
                setAuditBusy(true);
                setError(null);
                try {
                  const res = await callIpc<SecurityAuditReport>("ai_security_audit");
                  setAudit(res);
                  refreshAiState();
                } catch (err) {
                  setError(parseIpcError(err).message);
                } finally {
                  setAuditBusy(false);
                }
              }}
            >
              <ShieldCheck size={15} />
              {auditBusy ? "Running Audit…" : "Run Metadata-Only Security Audit"}
            </Button>
            {audit && (
              <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-3">
                <div className="flex flex-wrap gap-2">
                  <Badge tone="neutral">Analyzed: {audit.passwords_analyzed}</Badge>
                  <Badge tone="emerald">Strong: {audit.strong_count}</Badge>
                  <Badge tone="warning">Medium: {audit.medium_count}</Badge>
                  <Badge tone="danger">Weak: {audit.weak_count}</Badge>
                </div>
                <FormattedAiMessage content={audit.audit_report} />
              </div>
            )}
          </div>
        )}

        {tab === "model" && (
          <div className="w-full space-y-5">
            {/* Hardware Accelerator Card (Auto GPU / CPU Selection) */}
            {localModel && (
              <div className="rounded-[10px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h3 className="text-[14.5px] font-semibold text-[var(--text-primary)] flex items-center gap-2">
                      <Cpu size={17} className="text-[var(--accent-primary)]" />
                      Compute Engine (Automatic GPU / CPU Selection)
                    </h3>
                    <p className="text-[12.5px] text-[var(--text-secondary)] mt-1">
                      {localModel.gpu_detected && localModel.gpu_name
                        ? `Detected GPU: ${localModel.gpu_name}${
                            localModel.gpu_vram_mb
                              ? ` (${(localModel.gpu_vram_mb / 1024).toFixed(1)} GB VRAM)`
                              : ""
                          }`
                        : "No discrete GPU detected — running reliably on CPU."}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={localModel.active_device.startsWith("cuda") ? "emerald" : "info"}>
                      Active: {localModel.active_device.toUpperCase()}
                    </Badge>
                    <Badge tone={localModel.cuda_compiled ? "emerald" : "neutral"}>
                      {localModel.cuda_compiled ? "CUDA Enabled" : "CPU Build"}
                    </Badge>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    size="sm"
                    variant={localModel.compute_preference === "auto" ? "primary" : "secondary"}
                    onClick={() => handleSetComputePref("auto")}
                  >
                    Auto (GPU if available, else CPU)
                  </Button>
                  <Button
                    size="sm"
                    variant={localModel.compute_preference === "cpu" ? "primary" : "secondary"}
                    onClick={() => handleSetComputePref("cpu")}
                  >
                    Force CPU
                  </Button>
                </div>

                {localModel.compute_note && (
                  <p className="text-[11.5px] text-[var(--text-muted)] selectable">
                    {localModel.compute_note}
                  </p>
                )}
              </div>
            )}

            {/* Step 1: Custom C: / D: Model Storage Location */}
            <div className="rounded-[10px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <h3 className="text-[14.5px] font-semibold text-[var(--text-primary)] flex items-center gap-2">
                    <HardDrive size={17} className="text-[var(--accent-primary)]" />
                    Step 1: Model Storage Folder (C: / D: / Custom Location)
                  </h3>
                  <p className="text-[12.5px] text-[var(--text-secondary)] mt-1">
                    Only AI model files (.gguf and tokenizer.json) are saved here. Your encrypted
                    NullKey vault stays safely inside AppData.
                  </p>
                </div>
                {diskInfo && (
                  <div className="flex items-center gap-2">
                    <Badge tone={diskInfo.writable ? "emerald" : "danger"}>
                      {diskInfo.writable ? "Writable" : "Not Writable"}
                    </Badge>
                    {diskInfo.free_bytes !== null && (
                      <Badge tone={diskInfo.enough_for_1b ? "neutral" : "warning"}>
                        {formatBytes(diskInfo.free_bytes)} Free
                      </Badge>
                    )}
                  </div>
                )}
              </div>

              <div className="flex flex-wrap gap-2 items-center">
                <div className="flex-1 min-w-[260px]">
                  <TextInput
                    value={customDirInput}
                    onChange={(e) => setCustomDirInput(e.target.value)}
                    placeholder="e.g. D:\NullKeyModels or C:\Users\...\NullKey\models"
                  />
                </div>
                <Button
                  variant="secondary"
                  disabled={Boolean(localModel?.downloading)}
                  onClick={handleBrowseFolder}
                >
                  <FolderOpen size={15} />
                  Browse (C: / D:)
                </Button>
                <Button
                  variant="primary"
                  disabled={
                    Boolean(localModel?.downloading) ||
                    !customDirInput.trim() ||
                    customDirInput.trim() === localModel?.model_dir
                  }
                  onClick={() => applyCustomDirectory(customDirInput.trim())}
                >
                  Apply Path
                </Button>
                <Button
                  variant="ghost"
                  disabled={Boolean(localModel?.downloading)}
                  onClick={handleResetDefaultDir}
                >
                  Reset Default
                </Button>
              </div>
              {diskInfo?.error && (
                <div className="text-[12px] text-[var(--danger)]">{diskInfo.error}</div>
              )}
            </div>

            {/* Active Download Progress Banner */}
            {(downloadProgress || localModel?.downloading) && (
              <div className="rounded-[10px] bg-[var(--bg-surface)] border border-emerald-500/30 p-4 space-y-2.5">
                <div className="flex items-center justify-between gap-3">
                  <div className="text-[13px] font-medium text-[var(--text-primary)]">
                    {downloadProgress?.stage === "verifying_model" ||
                    downloadProgress?.stage === "verifying_tokenizer"
                      ? "Verifying SHA-256 checksum…"
                      : "Downloading Gemma 3 GGUF (TLS + SHA-256)…"}
                  </div>
                  <div className="flex items-center gap-3 text-[12px] text-[var(--text-secondary)]">
                    {downloadProgress && (
                      <span>
                        {formatBytes(downloadProgress.downloaded_bytes)} /{" "}
                        {formatBytes(downloadProgress.total_bytes)} ·{" "}
                        {downloadProgress.percent.toFixed(1)}% ({downloadProgress.speed_mbps} MB/s)
                      </span>
                    )}
                    <Button size="sm" variant="ghost" onClick={handleCancelDownload}>
                      <XCircle size={14} />
                      Cancel
                    </Button>
                  </div>
                </div>
                <div className="h-2 w-full rounded-full bg-[var(--bg-canvas)] overflow-hidden">
                  <div
                    className="h-full bg-[var(--accent-primary)] transition-all duration-200"
                    style={{ width: `${Math.min(100, downloadProgress?.percent ?? 4)}%` }}
                  />
                </div>
              </div>
            )}

            {/* Step 2: Model Selection & Controls */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {catalog.map((spec) => {
                const isSelected = localModel?.selected_model_id === spec.id;
                const isLoaded = isSelected && Boolean(localModel?.loaded_in_memory);
                return (
                  <div
                    key={spec.id}
                    className={`rounded-[10px] bg-[var(--bg-surface)] border p-5 flex flex-col justify-between gap-4 ${
                      isSelected
                        ? "border-[var(--accent-primary)]"
                        : "border-[var(--border-hairline)]"
                    }`}
                  >
                    <div className="space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="text-[14px] font-semibold text-[var(--text-primary)]">
                          {spec.display_name}
                        </div>
                        <div className="flex items-center gap-1.5">
                          {spec.recommended && <Badge tone="emerald">Recommended</Badge>}
                          {spec.installed && (
                            <Badge tone={isLoaded ? "emerald" : "neutral"}>
                              {isLoaded ? "Loaded in RAM" : "Installed"}
                            </Badge>
                          )}
                        </div>
                      </div>
                      <p className="text-[12.5px] text-[var(--text-secondary)]">
                        {spec.description}
                      </p>
                      <div className="text-[11.5px] text-[var(--text-muted)] space-y-0.5">
                        <div>
                          Download Size: {formatBytes(spec.total_size_bytes)} · RAM When Active: ~
                          {spec.estimated_ram_mb} MB
                        </div>
                        <div className="truncate">File: {spec.gguf_filename}</div>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-[var(--border-hairline)]">
                      {!spec.installed ? (
                        <Button
                          variant="primary"
                          disabled={
                            Boolean(localModel?.downloading) ||
                            (diskInfo ? !diskInfo.writable : false)
                          }
                          onClick={() => handleDownloadModel(spec.id)}
                        >
                          <DownloadSimple size={15} />
                          Download Model ({formatBytes(spec.total_size_bytes)})
                        </Button>
                      ) : (
                        <>
                          {isSelected ? (
                            <Badge tone="emerald">
                              <CheckCircle size={12} className="mr-1" />
                              Active Model
                            </Badge>
                          ) : (
                            <Button
                              size="sm"
                              variant="primary"
                              onClick={() =>
                                applyCustomDirectory(
                                  customDirInput.trim() || localModel?.model_dir || "",
                                  spec.id,
                                )
                              }
                            >
                              Set Active
                            </Button>
                          )}
                          {isLoaded && (
                            <Button size="sm" variant="secondary" onClick={handleUnloadRam}>
                              <Cpu size={14} />
                              Unload RAM
                            </Button>
                          )}
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => handleDeleteModel(spec.id)}
                          >
                            <Trash size={14} />
                            Delete Files
                          </Button>
                        </>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Architecture & Privacy Guarantees */}
            <div className="rounded-[10px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-4 text-[12px] text-[var(--text-secondary)] space-y-1.5">
              <div className="font-semibold text-[var(--text-primary)]">
                Pure-Rust In-Process Privacy Guarantees
              </div>
              <div>
                Completely optional — NullKey works offline with built-in deterministic heuristics
                even without any model downloaded.
              </div>
              <div>
                Runs directly inside NullKey memory — zero Ollama, zero extra background servers,
                zero localhost ports.
              </div>
              <div>
                Locking the vault (Ctrl+L), sleep/suspend, or idle timeout immediately drops the
                model weights from RAM.
              </div>
              <div>
                Passwords, notes, backup codes, and vault DEKs are never sent to model prompts.
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
