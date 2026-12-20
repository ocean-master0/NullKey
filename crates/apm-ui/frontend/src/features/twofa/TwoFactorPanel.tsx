import React, { useEffect, useState } from "react";
import { Keyhole, ShieldCheck } from "@phosphor-icons/react";
import { Badge, Button, FieldLabel, TextInput } from "../../components/UiPrimitives";
import {
  callIpc,
  parseIpcError,
  type TotpEnrollView,
  type TwoFaStatusView,
} from "../../lib/ipc";

export const TwoFactorPanel: React.FC<{ onStatusChanged?: () => void }> = ({
  onStatusChanged,
}) => {
  const [status, setStatus] = useState<TwoFaStatusView | null>(null);
  const [username, setUsername] = useState("");
  const [enroll, setEnroll] = useState<TotpEnrollView | null>(null);
  const [verifyCode, setVerifyCode] = useState("");
  const [disableMaster, setDisableMaster] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  const load = async () => {
    const st = await callIpc<TwoFaStatusView>("twofa_status");
    setStatus(st);
  };

  useEffect(() => {
    load().catch(() => {});
  }, []);

  const beginEnroll = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfo(null);
    try {
      const res = await callIpc<TotpEnrollView>("twofa_begin_enroll", { username });
      setEnroll(res);
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const verifyEnable = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const ok = await callIpc<boolean>("twofa_verify_enable", { code: verifyCode });
      if (!ok) {
        setError("Invalid 6-digit code. Check clock sync and retry.");
        return;
      }
      setEnroll(null);
      setVerifyCode("");
      setInfo("Two-Factor Authentication enabled and sealed under VaultDEK.");
      await load();
      onStatusChanged?.();
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  const handleDisable = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await callIpc("twofa_disable", { masterPassword: disableMaster });
      setDisableMaster("");
      setInfo("Two-Factor Authentication disabled.");
      await load();
      onStatusChanged?.();
    } catch (err) {
      setError(parseIpcError(err).message);
    }
  };

  return (
    <div className="rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] p-5 space-y-4">
      <div className="flex items-center justify-between border-b border-[var(--border-hairline)] pb-3">
        <div className="flex items-center gap-2">
          <Keyhole size={18} className="text-[var(--accent-primary)]" />
          <h3 className="text-[14px] font-semibold text-[var(--text-primary)]">
            Two-Factor Authentication (TOTP)
          </h3>
        </div>
        <Badge tone={status?.enabled ? "emerald" : "neutral"}>
          {status?.enabled ? `Enabled (${status.username ?? "active"})` : "Disabled"}
        </Badge>
      </div>

      {error && (
        <div className="rounded-[6px] border border-red-500/25 bg-red-500/10 px-3 py-2 text-[12px] text-[var(--danger)]">
          {error}
        </div>
      )}
      {info && (
        <div className="rounded-[6px] border border-emerald-500/25 bg-emerald-500/10 px-3 py-2 text-[12px] text-[var(--accent-primary)]">
          {info}
        </div>
      )}

      {status?.enabled ? (
        <form onSubmit={handleDisable} className="space-y-3">
          <p className="text-[12px] text-[var(--text-secondary)]">
            TOTP secret is encrypted in SQLite under <code className="font-secret">0x03</code>{" "}
            XChaCha20-Poly1305. Disabling requires Master Password confirmation.
          </p>
          <div className="flex gap-2">
            <TextInput
              type="password"
              className="font-secret"
              placeholder="Master Password to disable 2FA"
              value={disableMaster}
              onChange={(e) => setDisableMaster(e.target.value)}
            />
            <Button type="submit" variant="danger" disabled={!disableMaster}>
              Disable 2FA
            </Button>
          </div>
        </form>
      ) : enroll ? (
        <div className="space-y-4">
          <div className="flex flex-col sm:flex-row gap-4 items-center">
            <img
              src={enroll.qr_data_url}
              alt="TOTP Enrollment QR Code"
              className="w-36 h-36 rounded-[8px] border border-[var(--border-hairline)] bg-white p-1"
            />
            <div className="space-y-2 text-[12px]">
              <p className="text-[var(--text-primary)]">
                Scan this QR code with your authenticator app, or enter the Base32 secret manually:
              </p>
              <div className="font-secret text-[12.5px] bg-[var(--bg-canvas)] border border-[var(--border-hairline)] px-3 py-2 rounded-[6px] selectable break-all">
                {enroll.secret_base32}
              </div>
            </div>
          </div>
          <form onSubmit={verifyEnable} className="flex gap-2">
            <TextInput
              inputMode="numeric"
              maxLength={6}
              className="font-secret max-w-[180px]"
              placeholder="6-digit code"
              value={verifyCode}
              onChange={(e) => setVerifyCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
            />
            <Button type="submit" variant="primary" disabled={verifyCode.length !== 6}>
              <ShieldCheck size={15} />
              Verify & Enable
            </Button>
            <Button type="button" variant="ghost" onClick={() => setEnroll(null)}>
              Cancel
            </Button>
          </form>
        </div>
      ) : (
        <form onSubmit={beginEnroll} className="flex gap-2">
          <div className="flex-1">
            <FieldLabel htmlFor="tfa-user">Authenticator Account Label</FieldLabel>
            <TextInput
              id="tfa-user"
              placeholder="you@domain.com"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
          </div>
          <Button type="submit" variant="primary" className="self-end" disabled={!username.trim()}>
            Setup TOTP 2FA
          </Button>
        </form>
      )}
    </div>
  );
};
