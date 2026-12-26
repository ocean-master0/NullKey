import React from "react";
import { WarningCircle, ArrowsClockwise, Copy, Check } from "@phosphor-icons/react";
import { callIpc } from "../lib/ipc";

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
  stack: string;
  copied: boolean;
  reportId: string | null;
}

export function reportFrontendCrash(
  source: "frontend_error" | "frontend_rejection",
  location: string,
  message: string,
  details: string,
): Promise<{ id: string } | null> {
  return callIpc<{ id: string }>("crash_report_record_frontend", {
    source,
    location: location || "renderer",
    message: message || "Unknown renderer error",
    details: details || "",
  }).catch(() => null);
}

let hooksInstalled = false;
export function installGlobalCrashHandlers(): void {
  if (hooksInstalled || typeof window === "undefined") return;
  hooksInstalled = true;

  window.addEventListener("error", (ev) => {
    const loc = `${ev.filename || "unknown"}:${ev.lineno || 0}:${ev.colno || 0}`;
    const msg = ev.message || (ev.error instanceof Error ? ev.error.message : "Unhandled error");
    const stack = ev.error instanceof Error ? ev.error.stack || "" : "";
    void reportFrontendCrash("frontend_error", loc, msg, stack);
  });

  window.addEventListener("unhandledrejection", (ev) => {
    const reason = ev.reason;
    const msg =
      reason instanceof Error
        ? reason.message
        : typeof reason === "string"
          ? reason
          : "Unhandled promise rejection";
    const stack = reason instanceof Error ? reason.stack || "" : "";
    void reportFrontendCrash("frontend_rejection", "promise", msg, stack);
  });
}

export class ErrorBoundary extends React.Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = {
      hasError: false,
      message: "",
      stack: "",
      copied: false,
      reportId: null,
    };
  }

  static getDerivedStateFromError(error: Error): Partial<ErrorBoundaryState> {
    return {
      hasError: true,
      message: error?.message || "Unexpected UI error",
      stack: error?.stack || "",
    };
  }

  componentDidCatch(error: Error, info: React.ErrorInfo): void {
    const details = `${error?.stack || ""}\n\nComponent Stack:\n${info.componentStack || ""}`.trim();
    void reportFrontendCrash(
      "frontend_error",
      "React.ErrorBoundary",
      error?.message || "React render error",
      details,
    ).then((res) => {
      if (res?.id) {
        this.setState({ reportId: res.id });
      }
    });
  }

  private handleCopy = () => {
    const scrub = (s: string) =>
      s
        .replace(/(password|secret|token|api_key|otp|authorization|bearer)["'\s:=]+[^\s,"';&}]+/gi, "$1=[REDACTED]")
        .replace(/NKSH1:[^\s]+/gi, "NKSH1:[REDACTED]");
    const payload = [
      "NullKey Crash Report",
      this.state.reportId ? `Report ID: ${this.state.reportId}` : "",
      `Error: ${scrub(this.state.message)}`,
      "",
      scrub(this.state.stack),
    ]
      .filter(Boolean)
      .join("\n");
    void navigator.clipboard
      ?.writeText(payload)
      .then(() => {
        this.setState({ copied: true });
        setTimeout(() => this.setState({ copied: false }), 2000);
      })
      .catch(() => {});
  };

  render(): React.ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    return (
      <div className="h-screen w-screen flex items-center justify-center bg-[var(--bg-canvas)] text-[var(--text-primary)] p-6">
        <div className="w-full max-w-lg rounded-[12px] border border-red-500/30 bg-[var(--bg-surface)] p-6 shadow-2xl">
          <div className="flex items-start gap-3 mb-4">
            <div className="w-10 h-10 rounded-[8px] bg-red-500/12 border border-red-500/25 flex items-center justify-center text-[var(--danger)] shrink-0">
              <WarningCircle size={22} />
            </div>
            <div className="min-w-0">
              <h1 className="text-[16px] font-semibold">Something went wrong in the UI</h1>
              <p className="text-[13px] text-[var(--text-secondary)] mt-0.5">
                A sanitized diagnostic crash report was saved locally so you can inspect it later in
                Settings &rarr; Crash Reports. Your encrypted vault remains safe.
              </p>
            </div>
          </div>

          <div className="rounded-[8px] bg-[var(--bg-canvas)] border border-[var(--border-hairline)] p-3 mb-4 font-secret text-[12px] text-[var(--danger)] break-words max-h-40 overflow-y-auto selectable">
            {this.state.message}
          </div>

          {this.state.reportId && (
            <p className="text-[12px] text-[var(--text-muted)] mb-4">
              Saved report ID: <span className="font-secret text-[var(--text-secondary)]">{this.state.reportId}</span>
            </p>
          )}

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-[6px] bg-[var(--accent-btn-bg)] hover:bg-[var(--accent-hover)] text-[var(--accent-fg)] text-[13px] font-semibold cursor-pointer"
            >
              <ArrowsClockwise size={15} />
              Reload App
            </button>
            <button
              type="button"
              onClick={this.handleCopy}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[6px] bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] text-[var(--text-primary)] border border-[var(--border-hairline)] text-[13px] cursor-pointer"
            >
              {this.state.copied ? <Check size={15} /> : <Copy size={15} />}
              {this.state.copied ? "Copied" : "Copy Details"}
            </button>
          </div>
        </div>
      </div>
    );
  }
}
