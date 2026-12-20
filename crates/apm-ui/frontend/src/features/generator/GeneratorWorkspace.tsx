import React, { useEffect, useState } from "react";
import { ArrowsClockwise, Copy, PlusCircle } from "@phosphor-icons/react";
import { Badge, Button } from "../../components/UiPrimitives";
import { SecretText } from "../../components/SecretText";
import { callIpc, type GeneratedPasswordView } from "../../lib/ipc";

interface GeneratorWorkspaceProps {
  onUseInNewLogin: (password: string) => void;
}

export const GeneratorWorkspace: React.FC<GeneratorWorkspaceProps> = ({ onUseInNewLogin }) => {
  const [length, setLength] = useState(24);
  const [upper, setUpper] = useState(true);
  const [lower, setLower] = useState(true);
  const [digits, setDigits] = useState(true);
  const [special, setSpecial] = useState(true);
  const [result, setResult] = useState<GeneratedPasswordView | null>(null);
  const [genError, setGenError] = useState<string | null>(null);
  const rollSeqRef = React.useRef(0);

  const roll = async () => {
    const seq = ++rollSeqRef.current;
    setGenError(null);
    try {
      const res = await callIpc<GeneratedPasswordView>("generator_generate", {
        length,
        includeUpper: upper,
        includeLower: lower,
        includeDigits: digits,
        includeSpecial: special,
      });
      if (seq === rollSeqRef.current) {
        setResult(res);
      }
    } catch (err) {
      if (seq === rollSeqRef.current) {
        setGenError(err instanceof Error ? err.message : "Failed generating password.");
      }
    }
  };

  useEffect(() => {
    roll();
  }, [length, upper, lower, digits, special]);

  const tone =
    !result || result.strength >= 70 ? "emerald" : result.strength >= 40 ? "warning" : "danger";

  return (
    <div className="h-full overflow-y-auto bg-[var(--bg-canvas)] px-7 py-6">
      <div className="w-full space-y-5">
        <div className="border-b border-[var(--border-hairline)] pb-4">
          <h2 className="text-[20px] font-semibold text-[var(--text-primary)]">Password Studio</h2>
          <p className="text-[13.5px] text-[var(--text-secondary)]">
            Bias-free OS CSPRNG rejection sampling with minimum character class guarantees.
          </p>
        </div>

        <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-4">
          <div className="min-h-[60px] flex items-center justify-between gap-4 rounded-[8px] bg-[var(--bg-canvas)] border border-[var(--border-hairline)] px-4 py-3">
            <SecretText value={result?.password ?? ""} revealed={true} className="text-[18px]" />
            <Button size="sm" variant="ghost" onClick={roll} title="Regenerate">
              <ArrowsClockwise size={16} />
            </Button>
          </div>

          {result && (
            <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
              <div className="flex items-center gap-2">
                <Badge tone={tone}>
                  {result.label} · {result.strength}/100
                </Badge>
                <Badge tone="neutral">{result.entropy_bits} bits entropy</Badge>
              </div>
              <span className="text-[var(--text-secondary)]">{result.crack_time}</span>
            </div>
          )}

          <div className="space-y-3 pt-2 border-t border-[var(--border-hairline)]">
            <div className="flex items-center justify-between">
              <span className="text-[12px] font-medium text-[var(--text-primary)]">
                Character Length
              </span>
              <span className="font-secret text-[13px] text-[var(--accent-primary)]">{length}</span>
            </div>
            <input
              type="range"
              min={12}
              max={64}
              value={length}
              onChange={(e) => setLength(Number(e.target.value))}
              className="w-full accent-[var(--accent-primary)]"
            />
            <div className="flex flex-wrap gap-2 pt-1">
              {[
                ["Uppercase (A–Z)", upper, setUpper],
                ["Lowercase (a–z)", lower, setLower],
                ["Digits (0–9)", digits, setDigits],
                ["Symbols (!@#$)", special, setSpecial],
              ].map(([label, enabled, setter]) => (
                <button
                  key={label as string}
                  type="button"
                  onClick={() =>
                    (setter as React.Dispatch<React.SetStateAction<boolean>>)(!(enabled as boolean))
                  }
                  className={`px-3 py-1.5 rounded-[6px] text-[12px] border cursor-pointer transition-colors ${
                    enabled
                      ? "bg-[var(--bg-selected)] border-emerald-500/35 text-[var(--accent-primary)]"
                      : "bg-[var(--bg-canvas)] border-[var(--border-hairline)] text-[var(--text-secondary)]"
                  }`}
                >
                  {label as string}
                </button>
              ))}
            </div>
          </div>

          {genError && (
            <p className="text-[12px] text-[var(--danger)]">{genError}</p>
          )}
          <div className="flex gap-2.5 pt-2">
            <Button
              variant="primary"
              disabled={!result}
              onClick={() =>
                result &&
                callIpc("generator_copy_raw", { password: result.password }).catch(() =>
                  setGenError("Clipboard copy failed (unlock vault first)."),
                )
              }
            >
              <Copy size={15} />
              Copy to Clipboard (30s)
            </Button>
            <Button
              variant="secondary"
              disabled={!result}
              onClick={() => result && onUseInNewLogin(result.password)}
            >
              <PlusCircle size={15} />
              Use in New Login
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
};
