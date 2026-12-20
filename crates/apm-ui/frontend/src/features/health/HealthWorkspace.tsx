import React, { useEffect, useState } from "react";
import { ArrowRight, ArrowsClockwise, ShieldCheck } from "@phosphor-icons/react";
import { Badge, Button } from "../../components/UiPrimitives";
import { callIpc, parseIpcError, type HealthReportView } from "../../lib/ipc";

interface HealthWorkspaceProps {
  onFixSite: (site: string) => void;
}

export const HealthWorkspace: React.FC<HealthWorkspaceProps> = ({ onFixSite }) => {
  const [report, setReport] = useState<HealthReportView | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refresh = async () => {
    setBusy(true);
    setError(null);
    try {
      const r = await callIpc<HealthReportView>("health_compute");
      setReport(r);
    } catch (err) {
      setError(parseIpcError(err).message);
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    refresh();
  }, []);

  const score = report?.score ?? 0;
  const radius = 40;
  const circ = 2 * Math.PI * radius;
  const dash = circ - (score / 100) * circ;
  const ringColor =
    score >= 75 ? "var(--accent-primary)" : score >= 45 ? "var(--warning)" : "var(--danger)";

  return (
    <div className="h-full overflow-y-auto bg-[var(--bg-canvas)] px-7 py-6">
      <div className="w-full space-y-5">
        <div className="flex items-center justify-between border-b border-[var(--border-hairline)] pb-4">
          <div>
            <h2 className="text-[20px] font-semibold text-[var(--text-primary)]">Vault Health</h2>
            <p className="text-[13.5px] text-[var(--text-secondary)]">
              100% offline strength, reuse, stale, and quarantine diagnostics.
            </p>
          </div>
          <Button size="sm" variant="secondary" disabled={busy} onClick={refresh}>
            <ArrowsClockwise size={14} />
            Recalculate
          </Button>
        </div>

        {error && (
          <div className="rounded-[8px] border border-red-500/25 bg-red-500/10 px-3.5 py-2.5 text-[12px] text-[var(--danger)] break-words">
            {error}
          </div>
        )}

        {/* Score Ring + 4 Hairline Metric Tiles */}
        <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
          <div className="md:col-span-2 rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-4 flex items-center gap-4">
            <svg width="96" height="96" viewBox="0 0 96 96" className="shrink-0">
              <circle
                cx="48"
                cy="48"
                r={radius}
                fill="none"
                stroke="var(--border-hairline)"
                strokeWidth="7"
              />
              <circle
                cx="48"
                cy="48"
                r={radius}
                fill="none"
                stroke={ringColor}
                strokeWidth="7"
                strokeLinecap="round"
                strokeDasharray={circ}
                strokeDashoffset={dash}
                transform="rotate(-90 48 48)"
              />
              <text
                x="48"
                y="53"
                textAnchor="middle"
                fill="var(--text-primary)"
                className="font-secret text-[20px] font-semibold"
              >
                {score}
              </text>
            </svg>
            <div>
              <div className="text-[13px] font-semibold text-[var(--text-primary)]">
                Overall Vault Score
              </div>
              <div className="text-[12px] text-[var(--text-secondary)] mt-0.5">
                {report?.total ?? 0} total credentials analyzed
              </div>
            </div>
          </div>

          {[
            ["Strong", report?.breakdown.strong ?? 0, "emerald"],
            ["Weak", report?.breakdown.weak ?? 0, (report?.breakdown.weak ?? 0) > 0 ? "danger" : "neutral"],
            ["Reused Groups", report?.reused_groups.length ?? 0, (report?.reused_groups.length ?? 0) > 0 ? "warning" : "neutral"],
            ["Stale (>90d)", report?.breakdown.stale ?? 0, (report?.breakdown.stale ?? 0) > 0 ? "warning" : "neutral"],
          ].map(([label, val, tone]) => (
            <div
              key={label as string}
              className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-4 flex flex-col justify-between"
            >
              <span className="text-[11px] uppercase tracking-wider text-[var(--text-secondary)]">
                {label as string}
              </span>
              <div className="flex items-end justify-between mt-2">
                <span className="font-secret text-[22px] font-semibold text-[var(--text-primary)]">
                  {val as number}
                </span>
                <Badge tone={tone as "emerald" | "danger" | "warning" | "neutral"}>
                  {label as string}
                </Badge>
              </div>
            </div>
          ))}
        </div>

        {/* Actionable Issues Table */}
        <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--border-hairline)] text-[13px] font-semibold text-[var(--text-primary)]">
            Actionable Security Findings
          </div>
          {report &&
          report.weak.length === 0 &&
          report.reused_groups.length === 0 &&
          report.missing.length === 0 &&
          report.stale.length === 0 ? (
            <div className="p-6 flex items-center gap-3 text-[13px] text-[var(--accent-primary)]">
              <ShieldCheck size={20} weight="duotone" />
              All vault passwords are unique, fresh, and strong.
            </div>
          ) : (
            <div className="divide-y divide-[var(--border-hairline)]">
              {report?.weak.map((w, idx) => (
                <div key={`w-${w.site}-${idx}`} className="flex items-center justify-between px-4 py-2.5">
                  <div className="flex items-center gap-3">
                    <Badge tone="danger">Weak ({w.percent}%)</Badge>
                    <span className="text-[13px] text-[var(--text-primary)]">{w.site}</span>
                  </div>
                  <Button size="sm" variant="ghost" onClick={() => onFixSite(w.site)}>
                    Fix <ArrowRight size={13} />
                  </Button>
                </div>
              ))}
              {report?.reused_groups.map((grp, idx) => (
                <div key={`r-${idx}`} className="flex items-center justify-between px-4 py-2.5">
                  <div className="flex items-center gap-3">
                    <Badge tone="warning">Reused ({grp.length} sites)</Badge>
                    <span className="text-[12.5px] text-[var(--text-primary)]">{grp.join(", ")}</span>
                  </div>
                  <Button size="sm" variant="ghost" onClick={() => onFixSite(grp[0])}>
                    Rotate <ArrowRight size={13} />
                  </Button>
                </div>
              ))}
              {report?.missing.map((site, idx) => (
                <div key={`m-${site}-${idx}`} className="flex items-center justify-between px-4 py-2.5">
                  <div className="flex items-center gap-3">
                    <Badge tone="warning">Quarantined / Missing</Badge>
                    <span className="text-[13px] text-[var(--text-primary)]">{site}</span>
                  </div>
                  <Button size="sm" variant="ghost" onClick={() => onFixSite(site)}>
                    Repair <ArrowRight size={13} />
                  </Button>
                </div>
              ))}
              {report?.stale.map((site, idx) => (
                <div key={`s-${site}-${idx}`} className="flex items-center justify-between px-4 py-2.5">
                  <div className="flex items-center gap-3">
                    <Badge tone="info">Stale (&gt;90d)</Badge>
                    <span className="text-[13px] text-[var(--text-primary)]">{site}</span>
                  </div>
                  <Button size="sm" variant="ghost" onClick={() => onFixSite(site)}>
                    Inspect <ArrowRight size={13} />
                  </Button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
