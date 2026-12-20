import React from "react";

interface SecretTextProps {
  value: string;
  revealed: boolean;
  className?: string;
}

/**
 * Renders secrets using JetBrains Mono without ligatures.
 * When revealed, digits and symbols receive semantic tinting for unmistakable legibility.
 */
export const SecretText: React.FC<SecretTextProps> = ({ value, revealed, className = "" }) => {
  if (!revealed) {
    const maskLen = Math.min(Math.max(value.length || 12, 10), 20);
    return (
      <span
        className={`font-secret tracking-widest text-[var(--text-secondary)] ${className}`}
        aria-label="Hidden secret"
      >
        {"•".repeat(maskLen)}
      </span>
    );
  }

  return (
    <span className={`font-secret selectable break-all ${className}`}>
      {Array.from(value).map((ch, idx) => {
        if (ch >= "0" && ch <= "9") {
          return (
            <span key={idx} style={{ color: "var(--secret-digit)" }}>
              {ch}
            </span>
          );
        }
        if (!/[a-zA-Z0-9\s]/.test(ch)) {
          return (
            <span key={idx} style={{ color: "var(--secret-symbol)" }}>
              {ch}
            </span>
          );
        }
        return (
          <span key={idx} style={{ color: "var(--text-primary)" }}>
            {ch}
          </span>
        );
      })}
    </span>
  );
};
