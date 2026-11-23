"use client";
import React, { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Lock, UserPlus, LogIn, AlertTriangle, KeyRound } from "lucide-react";
import { apiFetch } from "@/lib/api";
import ThemeToggle from "@/components/ui/ThemeToggle";

export default function LoginPage() {
  const router = useRouter();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [registrationEnabled, setRegistrationEnabled] = useState<boolean>(false);
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [mfaRequired, setMfaRequired] = useState(false);
  const [totpCode, setTotpCode] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    apiFetch<{ registration_enabled: boolean }>("/auth/config")
      .then((cfg) => setRegistrationEnabled(Boolean(cfg.registration_enabled)))
      .catch(() => setRegistrationEnabled(false));
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      const endpoint = mode === "login" ? "/auth/login" : "/auth/register";
      const body =
        mode === "login"
          ? { email, password, ...(mfaRequired || totpCode ? { totp_code: totpCode } : {}) }
          : { email, full_name: fullName || "Security Operator", password };
      await apiFetch(endpoint, { method: "POST", body: JSON.stringify(body) });
      router.push("/");
    } catch (err: any) {
      if (err.message === "MFA_REQUIRED") {
        setMfaRequired(true);
        setError("Enter the 6-digit TOTP verification code from your authenticator app.");
      } else {
        setError(err.message);
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center p-4 bg-px-bg relative">
      <div className="absolute top-4 right-4">
        <ThemeToggle />
      </div>

      <div className="w-full max-w-md px-card p-8 space-y-6 shadow-xl">
        <div className="text-center space-y-2">
          <div className="w-24 h-24 mx-auto flex items-center justify-center">
            <img
              src="/brand/logo.svg"
              alt="POLEAXE Emblem"
              className="w-24 h-24 object-contain drop-shadow-lg"
            />
          </div>
          <h1 className="text-2xl font-bold tracking-widest text-px-text">POLEAXE</h1>
          <p className="text-xs text-px-muted">Unified Offensive Security Workbench • Authorized Operations Only</p>
        </div>

        {registrationEnabled && !mfaRequired && (
          <div className="grid grid-cols-2 gap-2 p-1 rounded-lg bg-px-bg border border-px-border">
            <button
              type="button"
              onClick={() => setMode("login")}
              className={`py-2 rounded-md text-xs font-semibold transition ${
                mode === "login" ? "bg-px-elevated text-px-accent" : "text-px-muted hover:text-px-text"
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => setMode("register")}
              className={`py-2 rounded-md text-xs font-semibold transition ${
                mode === "register" ? "bg-px-elevated text-px-accent" : "text-px-muted hover:text-px-text"
              }`}
            >
              Create Operator
            </button>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          {mode === "register" && registrationEnabled && (
            <div>
              <label className="block text-xs text-px-muted mb-1">Operator Name</label>
              <input className="px-input" required value={fullName} onChange={(e) => setFullName(e.target.value)} placeholder="Security Analyst" />
            </div>
          )}
          <div>
            <label className="block text-xs text-px-muted mb-1">Email</label>
            <input type="email" className="px-input" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="operator@poleaxe.local" />
          </div>
          <div>
            <label className="block text-xs text-px-muted mb-1">Password</label>
            <input type="password" className="px-input" required minLength={8} value={password} onChange={(e) => setPassword(e.target.value)} placeholder="••••••••" />
          </div>

          {mode === "login" && mfaRequired && (
            <div className="p-3 rounded-lg bg-px-elevated border border-px-brand/50 space-y-2">
              <label className="flex items-center gap-1.5 text-xs font-semibold text-px-brand">
                <KeyRound className="w-3.5 h-3.5" /> 6-Digit TOTP Authenticator Code
              </label>
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                autoFocus
                required
                className="px-input font-mono text-center tracking-[0.4em] text-base"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                placeholder="000000"
              />
            </div>
          )}

          {error && (
            <div className="p-3 rounded-lg bg-px-danger/15 border border-px-danger/40 text-xs text-px-danger flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" /> {error}
            </div>
          )}

          <button type="submit" disabled={loading} className="w-full px-btn-primary py-2.5">
            {mode === "login" ? <LogIn className="w-4 h-4" /> : <UserPlus className="w-4 h-4" />}
            {loading ? "Authenticating..." : mfaRequired ? "Verify MFA & Sign In" : mode === "login" ? "Sign In to Workbench" : "Create Operator Account"}
          </button>
        </form>

        <div className="pt-4 border-t border-px-border flex items-center gap-2 text-[11px] text-px-muted">
          <Lock className="w-3.5 h-3.5 text-px-brand shrink-0" />
          <span>HttpOnly cookie • Revocable JWT • TOTP MFA • Tamper-evident audit chain.</span>
        </div>
      </div>
    </div>
  );
}
