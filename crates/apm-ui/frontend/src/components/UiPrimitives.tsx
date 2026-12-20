import React, { useEffect } from "react";

type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";

interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: "sm" | "md";
}

const BUTTON_STYLES: Record<ButtonVariant, string> = {
  primary:
    "bg-[var(--accent-btn-bg)] hover:bg-[var(--accent-hover)] text-[var(--accent-fg)] border border-transparent font-semibold",
  secondary:
    "bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] text-[var(--text-primary)] border border-[var(--border-hairline)]",
  ghost:
    "bg-transparent hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] border border-transparent",
  danger:
    "bg-red-500/12 hover:bg-red-500/20 text-[var(--danger)] border border-red-500/25 font-medium",
};

export const Button: React.FC<ButtonProps> = ({
  variant = "secondary",
  size = "md",
  className = "",
  disabled,
  children,
  ...rest
}) => {
  const pad = size === "sm" ? "px-3 py-1.5 text-[13px]" : "px-4 py-2 text-[14px]";
  return (
    <button
      disabled={disabled}
      className={`inline-flex items-center justify-center gap-1.5 rounded-[6px] transition-colors duration-150 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--border-focus)] disabled:opacity-45 disabled:pointer-events-none cursor-pointer ${pad} ${BUTTON_STYLES[variant]} ${className}`}
      {...rest}
    >
      {children}
    </button>
  );
};

interface BadgeProps {
  tone?: "neutral" | "emerald" | "warning" | "danger" | "info";
  children: React.ReactNode;
  className?: string;
}

const BADGE_STYLES = {
  neutral: "bg-[var(--bg-elevated)] text-[var(--text-secondary)] border-[var(--border-hairline)]",
  emerald: "bg-emerald-500/12 text-emerald-400 border-emerald-500/25",
  warning: "bg-amber-500/12 text-amber-400 border-amber-500/25",
  danger: "bg-red-500/12 text-red-400 border-red-500/25",
  info: "bg-sky-500/12 text-sky-400 border-sky-500/25",
};

export const Badge: React.FC<BadgeProps> = ({ tone = "neutral", children, className = "" }) => (
  <span
    className={`inline-flex items-center gap-1 rounded-[6px] border px-2.5 py-0.5 text-[12px] font-medium leading-4 ${BADGE_STYLES[tone]} ${className}`}
  >
    {children}
  </span>
);

export const FieldLabel: React.FC<{ children: React.ReactNode; htmlFor?: string }> = ({
  children,
  htmlFor,
}) => (
  <label
    htmlFor={htmlFor}
    className="block text-[12px] font-medium uppercase tracking-wider text-[var(--text-secondary)] mb-1.5"
  >
    {children}
  </label>
);

export const TextInput = React.forwardRef<
  HTMLInputElement,
  React.InputHTMLAttributes<HTMLInputElement>
>(({ className = "", ...rest }, ref) => (
  <input
    ref={ref}
    className={`w-full rounded-[6px] bg-[var(--bg-canvas)] border border-[var(--border-hairline)] px-3.5 py-2.5 text-[14px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-[var(--border-focus)] transition-colors ${className}`}
    {...rest}
  />
));
TextInput.displayName = "TextInput";

export const TextArea: React.FC<React.TextareaHTMLAttributes<HTMLTextAreaElement>> = ({
  className = "",
  ...rest
}) => (
  <textarea
    className={`w-full rounded-[6px] bg-[var(--bg-canvas)] border border-[var(--border-hairline)] px-3.5 py-2.5 text-[14px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-[var(--border-focus)] transition-colors resize-y ${className}`}
    {...rest}
  />
);

export const SiteMonogram: React.FC<{ label: string; size?: "sm" | "lg" }> = ({
  label,
  size = "sm",
}) => {
  const clean = label.replace(/^https?:\/\//i, "").trim();
  const letters = (clean.slice(0, 2) || "AP").toUpperCase();
  const dims = size === "lg" ? "w-10 h-10 text-sm rounded-[8px]" : "w-8 h-8 text-xs rounded-[6px]";
  return (
    <div
      className={`${dims} shrink-0 flex items-center justify-center font-semibold border border-[var(--border-hairline)] bg-[var(--bg-elevated)] text-[var(--text-primary)]`}
      aria-hidden="true"
    >
      {letters}
    </div>
  );
};

export const EmptyState: React.FC<{
  icon: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ icon, title, description, action }) => (
  <div className="h-full flex flex-col items-center justify-center text-center p-8 max-w-sm mx-auto">
    <div className="w-11 h-11 rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] flex items-center justify-center text-[var(--text-secondary)] mb-3">
      {icon}
    </div>
    <h3 className="text-[14px] font-semibold text-[var(--text-primary)] mb-1">{title}</h3>
    <p className="text-[12px] text-[var(--text-secondary)] mb-4 leading-relaxed">{description}</p>
    {action}
  </div>
);

export const Modal: React.FC<{
  open: boolean;
  onClose: () => void;
  title: string;
  children: React.ReactNode;
  maxWidthClass?: string;
}> = ({ open, onClose, title, children, maxWidthClass = "max-w-lg" }) => {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-xs p-4"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        className={`w-full ${maxWidthClass} rounded-[12px] bg-[var(--bg-elevated)] border border-[var(--border-hairline)] shadow-2xl overflow-hidden`}
      >
        <div className="flex items-center justify-between px-4 py-3 border-b border-[var(--border-hairline)]">
          <h2 className="text-[14px] font-semibold text-[var(--text-primary)]">{title}</h2>
          <button
            type="button"
            onClick={onClose}
            className="text-[var(--text-secondary)] hover:text-[var(--text-primary)] text-xs px-2 py-1 rounded-[6px] hover:bg-[var(--bg-hover)] cursor-pointer"
          >
            Esc
          </button>
        </div>
        <div className="p-4 max-h-[80vh] overflow-y-auto">{children}</div>
      </div>
    </div>
  );
};
