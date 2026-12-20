import React from "react";

/**
 * Geometric vault & lattice emblem from Logo Design/logo-pack/logo/option1-desktop-icon/icon.svg
 */
export const AppLogo: React.FC<{ size?: number; className?: string }> = ({
  size = 24,
  className = "",
}) => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    viewBox="0 0 256 256"
    width={size}
    height={size}
    role="img"
    aria-label="NullKey Logo"
    className={`shrink-0 ${className}`}
  >
    <defs>
      <linearGradient id="apmTile" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0" stopColor="#1B1F29" />
        <stop offset="0.55" stopColor="#13161D" />
        <stop offset="1" stopColor="#101319" />
      </linearGradient>
      <linearGradient id="apmEmL" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0" stopColor="#34D399" />
        <stop offset="0.5" stopColor="#10B981" />
        <stop offset="1" stopColor="#0B9468" />
      </linearGradient>
      <linearGradient id="apmEmR" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0" stopColor="#14B882" />
        <stop offset="0.5" stopColor="#0C9F70" />
        <stop offset="1" stopColor="#087552" />
      </linearGradient>
      <linearGradient id="apmPtL" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0" stopColor="#FFFFFF" />
        <stop offset="1" stopColor="#ECEEF2" />
      </linearGradient>
      <linearGradient id="apmPtR" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0" stopColor="#D9DDE5" />
        <stop offset="1" stopColor="#BFC5D0" />
      </linearGradient>
    </defs>
    <rect x="6" y="6" width="244" height="244" rx="58" fill="url(#apmTile)" stroke="#262B36" strokeWidth="2" />
    <path d="M123.50 211.40 L51.79 170.00 L51.79 82.00 L123.50 40.60 Z" fill="url(#apmEmL)" />
    <path d="M132.50 40.60 L204.21 82.00 L204.21 170.00 L132.50 211.40 Z" fill="url(#apmEmR)" />
    <path d="M123.50 181.40 L77.77 155.00 L77.77 97.00 L123.50 70.60 Z" fill="url(#apmPtL)" />
    <path d="M132.50 70.60 L178.23 97.00 L178.23 155.00 L132.50 181.40 Z" fill="url(#apmPtR)" />
    <path d="M115.47 119.25 A15 15 0 1 1 140.53 119.25 L143.00 158.00 L113.00 158.00 Z" fill="#13161D" />
  </svg>
);
