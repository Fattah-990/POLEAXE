"use client";
import React, { useEffect, useState } from "react";
import { Shield, KeyRound, CheckCircle2, AlertTriangle, ShieldCheck } from "lucide-react";
import { apiFetch, changePassword, deleteReconProviders, getReconProviders, upsertReconProviders, ReconProviderStatus } from "@/lib/api";

export default function SettingsAuditPage() {
  const [sys, setSys] = useState<any>(null);
  const [me, setMe] = useState<any>(null);
  const [events, setEvents] = useState<any[]>([]);
  const [chainStatus, setChainStatus] = useState<any>(null);
  const [verifyingChain, setVerifyingChain] = useState(false);

  // TOTP MFA state
  const [mfaSetup, setMfaSetup] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [disablePass, setDisablePass] = useState("");
  const [mfaMsg, setMfaMsg] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [curPass, setCurPass] = useState("");
  const [newPass, setNewPass] = useState("");
  const [passMsg, setPassMsg] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [auditFilter, setAuditFilter] = useState("");
  const [reconStatus, setReconStatus] = useState<ReconProviderStatus | null>(null);
  const [reconRawJson, setReconRawJson] = useState('{\n  "shodan": [],\n  "virustotal": [],\n  "github": []\n}');
  const [reconMsg, setReconMsg] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  const loadAll = () => {
    Promise.all([apiFetch("/settings/system"), apiFetch("/auth/me"), apiFetch("/audit-events")]).then(([s, u, e]) => {
      setSys(s);
      setMe(u);
      setEvents(e);
    });
    getReconProviders().then(setReconStatus).catch(() => {});
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleVerifyChain = async () => {
    setVerifyingChain(true);
    try {
      const res = await apiFetch("/audit-events/verify");
      setChainStatus(res);
    } finally {
      setVerifyingChain(false);
    }
  };

  const handleStartMfaSetup = async () => {
    setMfaMsg(null);
    try {
      const res = await apiFetch("/auth/mfa/setup", { method: "POST" });
      setMfaSetup(res);
    } catch (e: any) {
      setMfaMsg({ type: "err", text: e.message });
    }
  };

  const handleEnableMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setMfaMsg(null);
    try {
      await apiFetch("/auth/mfa/enable", { method: "POST", body: JSON.stringify({ code: totpCode }) });
      setMfaSetup(null);
      setTotpCode("");
      setMfaMsg({ type: "ok", text: "TOTP MFA is now enabled on your operator account." });
      loadAll();
    } catch (err: any) {
      setMfaMsg({ type: "err", text: err.message });
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPassMsg(null);
    try {
      await changePassword(curPass, newPass);
      setCurPass("");
      setNewPass("");
      setPassMsg({ type: "ok", text: "Operator password updated successfully." });
      loadAll();
    } catch (err: any) {
      setPassMsg({ type: "err", text: err.message });
    }
  };

  const handleDisableMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setMfaMsg(null);
    try {
      await apiFetch("/auth/mfa/disable", {
        method: "POST",
        body: JSON.stringify({ password: disablePass, code: totpCode }),
      });
      setDisablePass("");
      setTotpCode("");
      setMfaMsg({ type: "ok", text: "TOTP MFA has been disabled." });
      loadAll();
    } catch (err: any) {
      setMfaMsg({ type: "err", text: err.message });
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Settings, TOTP MFA &amp; Tamper-Evident Audit Log</h1>
        <p className="text-sm text-px-muted">Control plane security posture, operator multi-factor authentication, and SHA-256 hash-chained accountability trail.</p>
      </div>

      {sys && (
        <div className="px-card p-5 grid grid-cols-2 md:grid-cols-4 gap-4 text-xs">
          <div><span className="text-px-muted block">Version</span><span className="font-mono text-px-brand font-bold">v{sys.version || "1.0.6"}</span></div>
          <div><span className="text-px-muted block">Environment</span><span className="font-mono text-px-accent">{sys.environment}</span></div>
          <div><span className="text-px-muted block">Execution Mode</span><span className="font-mono text-px-text">{sys.execution_mode}</span></div>
          <div><span className="text-px-muted block">Evidence Storage</span><span className="font-mono text-px-text">{sys.storage_backend}</span></div>
          <div><span className="text-px-muted block">Worker DNS Scope Validation</span><span className="font-mono text-px-success">{String(sys.scope_resolve_dns)}</span></div>
          <div><span className="text-px-muted block">Allow Private Lab Ranges</span><span className={`font-mono ${sys.allow_private_lab ? "text-px-warning font-semibold" : "text-px-success"}`}>{String(sys.allow_private_lab)}</span></div>
          <div><span className="text-px-muted block">Secure Cookie Default</span><span className={`font-mono ${sys.cookie_secure ? "text-px-success" : sys.environment === "production" ? "text-px-danger font-semibold" : "text-px-warning"}`}>{String(sys.cookie_secure)}{!sys.cookie_secure && sys.environment === "production" ? " (INSECURE IN PROD)" : ""}</span></div>
          <div><span className="text-px-muted block">Repositories Path</span><span className="font-mono text-px-text">{sys.repositories_dir}</span></div>
        </div>
      )}

      {/* TOTP Multi-Factor Authentication Panel */}
      <div className="px-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-semibold text-sm">
            <KeyRound className="w-4 h-4 text-px-brand" /> Operator TOTP Multi-Factor Authentication (RFC 6238)
          </div>
          {me && (
            <span
              className={`text-xs font-mono px-2.5 py-1 rounded-full border ${
                me.mfa_enabled
                  ? "bg-px-success/15 text-px-success border-px-success/40"
                  : "bg-px-warning/15 text-px-warning border-px-warning/40"
              }`}
            >
              {me.mfa_enabled ? "MFA ENABLED" : "MFA NOT ENABLED"}
            </span>
          )}
        </div>

        {mfaMsg && (
          <div
            className={`p-3 rounded-lg text-xs flex items-center gap-2 border ${
              mfaMsg.type === "ok"
                ? "bg-px-success/15 border-px-success/40 text-px-success"
                : "bg-px-danger/15 border-px-danger/40 text-px-danger"
            }`}
          >
            {mfaMsg.type === "ok" ? <CheckCircle2 className="w-4 h-4" /> : <AlertTriangle className="w-4 h-4" />}
            <span>{mfaMsg.text}</span>
          </div>
        )}

        {me && !me.mfa_enabled && !mfaSetup && (
          <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-px-muted">
            <p>Protect your POLEAXE operator session with a 6-digit authenticator app (Google Authenticator, Aegis, Authy, 1Password).</p>
            <button onClick={handleStartMfaSetup} className="px-btn-primary text-xs">
              Configure TOTP MFA
            </button>
          </div>
        )}

        {mfaSetup && (
          <form onSubmit={handleEnableMfa} className="space-y-3 p-4 rounded-lg bg-px-elevated border border-px-border text-xs">
            <p className="text-px-text font-medium">1. Add this Base32 secret (or otpauth URI) to your authenticator app:</p>
            <div className="p-2.5 rounded bg-px-bg border border-px-border font-mono text-sm tracking-widest text-px-brand select-all">
              {mfaSetup.secret}
            </div>
            <div className="p-2 rounded bg-px-bg border border-px-border font-mono text-[11px] text-px-muted break-all select-all">
              {mfaSetup.otpauth_uri}
            </div>
            <p className="text-px-text font-medium">2. Enter the 6-digit code generated by your app to activate MFA:</p>
            <div className="flex flex-wrap items-center gap-3">
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                required
                className="px-input max-w-[180px] font-mono text-center tracking-[0.35em]"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                placeholder="123456"
              />
              <button type="submit" className="px-btn-primary text-xs">Verify &amp; Enable MFA</button>
              <button type="button" onClick={() => setMfaSetup(null)} className="px-btn-secondary text-xs">Cancel</button>
            </div>
          </form>
        )}

        {me && me.mfa_enabled && (
          <form onSubmit={handleDisableMfa} className="space-y-3 p-4 rounded-lg bg-px-elevated/60 border border-px-border text-xs">
            <p className="text-px-muted">To disable MFA, confirm your current password and a valid 6-digit authenticator code:</p>
            <div className="flex flex-wrap items-center gap-3">
              <input
                type="password"
                required
                className="px-input max-w-[220px]"
                value={disablePass}
                onChange={(e) => setDisablePass(e.target.value)}
                placeholder="Current password"
              />
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                required
                className="px-input max-w-[160px] font-mono text-center tracking-[0.3em]"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                placeholder="TOTP code"
              />
              <button type="submit" className="px-btn-danger text-xs">Disable MFA</button>
            </div>
          </form>
        )}
      </div>

      {/* Operator Password Rotation */}
      <div className="px-card p-5 space-y-3">
        <div className="font-semibold text-sm flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-px-accent" /> Rotate Operator Password
        </div>
        {passMsg && (
          <div
            className={`p-3 rounded-lg text-xs border ${
              passMsg.type === "ok"
                ? "bg-px-success/15 border-px-success/40 text-px-success"
                : "bg-px-danger/15 border-px-danger/40 text-px-danger"
            }`}
          >
            {passMsg.text}
          </div>
        )}
        <form onSubmit={handleChangePassword} className="flex flex-wrap items-center gap-3">
          <input
            type="password"
            required
            className="px-input max-w-[240px] text-xs"
            placeholder="Current password"
            value={curPass}
            onChange={(e) => setCurPass(e.target.value)}
          />
          <input
            type="password"
            required
            minLength={12}
            className="px-input max-w-[260px] text-xs"
            placeholder="New password (min 12 chars)"
            value={newPass}
            onChange={(e) => setNewPass(e.target.value)}
          />
          <button type="submit" className="px-btn-secondary text-xs">
            Update Password
          </button>
        </form>
      </div>

      {/* Recon Provider Vault (Subfinder -pc Encrypted) */}
      <div className="px-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="font-semibold text-base">Recon Provider Vault (Subfinder OSINT Keys)</h2>
            <p className="text-xs text-px-muted">
              Encrypted per-operator via AEAD and injected into ephemeral 0600 provider-config.yaml inside worker work_dir.
            </p>
          </div>
          {reconStatus?.configured && (
            <span className="text-xs font-mono px-2.5 py-1 rounded bg-px-success/15 text-px-success border border-px-success/30">
              Configured: {reconStatus.providers.join(", ")}
            </span>
          )}
        </div>
        {reconMsg && (
          <div className={`text-xs p-2.5 rounded-lg border ${reconMsg.type === "ok" ? "bg-px-success/10 border-px-success/30 text-px-success" : "bg-px-danger/10 border-px-danger/30 text-px-danger"}`}>
            {reconMsg.text}
          </div>
        )}
        <textarea rows={5} className="px-input font-mono text-xs w-full" value={reconRawJson} onChange={(e) => setReconRawJson(e.target.value)} />
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className="px-btn-primary text-xs"
            onClick={async () => {
              setReconMsg(null);
              try {
                const status = await upsertReconProviders(JSON.parse(reconRawJson));
                setReconStatus(status);
                setReconMsg({ type: "ok", text: `Saved encrypted provider keys (${status.providers.join(", ") || "none"}).` });
              } catch (err: any) {
                setReconMsg({ type: "err", text: err?.message || "Invalid JSON" });
              }
            }}
          >
            Save Encrypted Keys
          </button>
          <button
            type="button"
            className="px-btn-secondary text-xs"
            onClick={async () => {
              setReconMsg(null);
              try {
                await deleteReconProviders();
                setReconStatus({ configured: false, providers: [], key_counts: {}, updated_at: null });
                setReconMsg({ type: "ok", text: "Cleared stored Recon Provider keys." });
              } catch (err: any) {
                setReconMsg({ type: "err", text: err?.message || "Failed to clear keys" });
              }
            }}
          >
            Clear Keys
          </button>
        </div>
      </div>

      {/* Tamper-Evident Audit Log */}
      <div className="px-card overflow-x-auto">
        <div className="p-4 border-b border-px-border flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 font-semibold text-sm">
            <Shield className="w-4 h-4 text-px-accent" /> Audit Events ({events.length})
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <input
              className="px-input w-56 text-xs py-1.5"
              placeholder="Filter actor / action / ref..."
              value={auditFilter}
              onChange={(e) => setAuditFilter(e.target.value)}
            />
            {chainStatus && (
              <span
                className={`text-xs font-mono px-2.5 py-1 rounded border ${
                  chainStatus.valid
                    ? "bg-px-success/15 text-px-success border-px-success/40"
                    : "bg-px-danger/15 text-px-danger border-px-danger/40"
                }`}
              >
                {chainStatus.valid
                  ? `CHAIN INTACT (${chainStatus.checked_events} events)`
                  : `INTEGRITY WARNING: ${chainStatus.reason}`}
              </span>
            )}
            <button onClick={handleVerifyChain} disabled={verifyingChain} className="px-btn-secondary text-xs py-1.5">
              <ShieldCheck className="w-3.5 h-3.5" />
              {verifyingChain ? "Verifying..." : "Verify SHA-256 Hash Chain"}
            </button>
          </div>
        </div>
        

      <table className="w-full text-xs text-left">
          <thead className="text-px-muted border-b border-px-border bg-px-elevated/40">
            <tr>
              <th className="p-3">Timestamp (UTC)</th>
              <th className="p-3">Actor</th>
              <th className="p-3">Action</th>
              <th className="p-3">Target Ref</th>
              <th className="p-3">Result</th>
              <th className="p-3">Event Hash</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-px-border/50">
            {events.filter((e) => !auditFilter.trim() || `${e.actor} ${e.action} ${e.target_ref} ${e.result}`.toLowerCase().includes(auditFilter.trim().toLowerCase())).map((e) => (
              <tr key={e.id}>
                <td className="p-3 font-mono text-[11px] text-px-muted">{new Date(e.timestamp).toISOString()}</td>
                <td className="p-3">{e.actor}</td>
                <td className="p-3 font-mono text-px-accent">{e.action}</td>
                <td className="p-3 font-mono text-[11px]">{e.target_ref || "-"}</td>
                <td className="p-3">
                  <span className={e.result === "success" ? "text-px-success" : "text-px-danger"}>{e.result}</span>
                </td>
                <td className="p-3 font-mono text-[11px] text-px-muted" title={e.event_hash || ""}>
                  {e.event_hash ? `${e.event_hash.slice(0, 12)}…` : "-"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
