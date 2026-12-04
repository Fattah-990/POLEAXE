"use client";
import React, { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import {
  Lock,
  UserPlus,
  LogIn,
  AlertTriangle,
  KeyRound,
  ShieldCheck,
  Crosshair,
  Terminal,
  Sparkles,
} from "lucide-react";
import { apiFetch } from "@/lib/api";
import ThemeToggle from "@/components/ui/ThemeToggle";
import { triggerPoleaxeSplash } from "@/components/ui/SplashScreen";

const HIGHLIGHTS = [
  {
    icon: ShieldCheck,
    title: "Strict Scope & Policy Guardrails",
    desc: "Dual-plane isolation with hard scope enforcement and human-in-the-loop approval gates.",
  },
  {
    icon: Crosshair,
    title: "Multi-Severity Hunt Intelligence",
    desc: "Correlates low through critical signals across endpoints, parameters, and coverage gaps.",
  },
  {
    icon: Terminal,
    title: "Controlled Execution & Audit Chain",
    desc: "Argument-array worker execution backed by evidence hashing and tamper-evident audit logs.",
  },
];

export default function LoginPage() {
  const router = useRouter();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [registrationEnabled, setRegistrationEnabled] = useState<boolean>(false);
  const [bootstrapRequired, setBootstrapRequired] = useState<boolean>(false);
  const [cookieSecureWarning, setCookieSecureWarning] = useState<boolean>(false);
  const [version, setVersion] = useState<string>("1.0.6");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [mfaRequired, setMfaRequired] = useState(false);
  const [totpCode, setTotpCode] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    apiFetch<{
      registration_enabled: boolean;
      bootstrap_required?: boolean;
      cookie_secure?: boolean;
      version?: string;
    }>("/auth/config")
      .then((cfg) => {
        const regOpen = Boolean(cfg.registration_enabled);
        const firstRun = Boolean(cfg.bootstrap_required);
        setRegistrationEnabled(regOpen);
        setBootstrapRequired(firstRun);
        if (firstRun && regOpen) {
          setMode("register");
        }
        if (cfg.version) {
          setVersion(cfg.version);
        }
        if (typeof window !== "undefined") {
          const isHttp = window.location.protocol === "http:";
          const host = window.location.hostname;
          const isLocal = host === "localhost" || host === "127.0.0.1" || host === "::1";
          if (Boolean(cfg.cookie_secure) && isHttp && !isLocal) {
            setCookieSecureWarning(true);
          }
        }
      })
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
      triggerPoleaxeSplash(2200);
      await new Promise((resolve) => setTimeout(resolve, 350));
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
    <div className="min-h-screen grid lg:grid-cols-12 bg-px-bg relative overflow-hidden">
      <div className="absolute top-4 right-4 z-20">
        <ThemeToggle />
      </div>

      <section className="relative lg:col-span-7 bg-px-sidebarBg text-px-sidebarText px-hero-grid border-b lg:border-b-0 lg:border-r border-px-sidebarBorder flex flex-col justify-between p-8 sm:p-12 lg:p-16 overflow-hidden">
        <div className="pointer-events-none absolute -top-28 -left-24 w-96 h-96 rounded-full bg-px-accent/15 blur-3xl" />
        <div className="pointer-events-none absolute -bottom-32 right-0 w-80 h-80 rounded-full bg-sky-500/10 blur-3xl" />

        <div className="relative z-10 flex items-center gap-3">
          <img src="/brand/logo.svg" alt="POLEAXE" className="w-10 h-10 object-contain drop-shadow" />
          <div>
            <div className="font-display font-bold text-lg tracking-[0.18em] text-white">POLEAXE</div>
            <div className="font-mono text-[10px] uppercase tracking-[0.22em] text-px-sidebarMuted">
              Offensive Security Workbench
            </div>
          </div>
        </div>

        <div className="relative z-10 my-10 lg:my-0 max-w-xl space-y-6">
          <div className="space-y-3">
            <h1 className="font-display text-4xl sm:text-5xl font-bold tracking-tight text-white leading-[1.1]">
              Find<span className="text-px-accent">.</span> Analyze<span className="text-px-accent">.</span> Fix
              <span className="text-px-accent">.</span>
            </h1>
            <p className="text-sm sm:text-base text-px-sidebarMuted leading-relaxed">
              POLEAXE is a unified, project-centric offensive security and bug hunting workbench built for authorized
              operations. It brings asset discovery, policy-gated scanning, multi-perspective intelligence correlation,
              evidence tracking, and reporting into a single controlled workspace.
            </p>
          </div>

          <div className="grid gap-3 pt-2">
            {HIGHLIGHTS.map((item) => {
              const Icon = item.icon;
              return (
                <div
                  key={item.title}
                  className="flex items-start gap-3.5 p-3.5 rounded-xl bg-px-sidebarSurface/75 border border-px-sidebarBorder/90"
                >
                  <div className="p-2 rounded-lg bg-px-accent/15 text-px-accent shrink-0 mt-0.5">
                    <Icon className="w-4 h-4" />
                  </div>
                  <div className="min-w-0">
                    <div className="text-sm font-semibold text-white">{item.title}</div>
                    <p className="text-xs text-px-sidebarMuted leading-relaxed mt-0.5">{item.desc}</p>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="relative z-10 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-px-sidebarMuted/80 pt-4 border-t border-px-sidebarBorder/80">
          <span>AUTHORIZED SECURITY OPERATIONS ONLY</span>
          <span>v{version} CONTROL PLANE</span>
        </div>
      </section>

      <section className="lg:col-span-5 flex items-center justify-center p-6 sm:p-10 lg:p-12 bg-px-bg">
        <div className="w-full max-w-md px-card p-8 space-y-6 shadow-xl">
          <div className="space-y-1.5">
            <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-full bg-px-accent/10 border border-px-accent/25 text-[11px] font-mono font-semibold text-px-accent">
              <Lock className="w-3 h-3" /> {bootstrapRequired ? "FIRST-RUN BOOTSTRAP" : "OPERATOR ACCESS"}
            </div>
            <h2 className="font-display text-2xl font-bold text-px-text tracking-tight pt-1">
              {mode === "login" ? "Sign In to Workbench" : "Create Operator Account"}
            </h2>
            <p className="text-xs text-px-muted">
              {bootstrapRequired && mode === "register"
                ? "Create your initial administrator account. Public registration locks automatically once created."
                : "Authenticate with your operator credentials to access authorized engagements."}
            </p>
          </div>

          {bootstrapRequired && registrationEnabled && (
            <div className="p-3 rounded-lg bg-px-info/15 border border-px-info/35 text-xs text-px-info flex items-start gap-2">
              <Sparkles className="w-4 h-4 shrink-0 mt-0.5" />
              <span>Fresh installation detected (0 operators). Complete one-time bootstrap setup below.</span>
            </div>
          )}

          {cookieSecureWarning && (
            <div className="p-3 rounded-lg bg-px-warning/15 border border-px-warning/40 text-xs text-px-warning flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>
                <strong>HTTPS Required:</strong> <code>COOKIE_SECURE=true</code> is active while accessing over plain HTTP.
                Enable HTTPS via Caddy (<code>POLEAXE_DOMAIN</code>) or set <code>COOKIE_SECURE=false</code> in <code>.env</code> for local HTTP testing.
              </span>
            </div>
          )}

          {registrationEnabled && !mfaRequired && (
            <div className="grid grid-cols-2 gap-1.5 p-1 rounded-lg bg-px-bg border border-px-border">
              <button
                type="button"
                onClick={() => setMode("login")}
                className={`py-2 rounded-md text-xs font-semibold transition ${
                  mode === "login" ? "bg-px-surface text-px-accent shadow-sm" : "text-px-muted hover:text-px-text"
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => setMode("register")}
                className={`py-2 rounded-md text-xs font-semibold transition ${
                  mode === "register" ? "bg-px-surface text-px-accent shadow-sm" : "text-px-muted hover:text-px-text"
                }`}
              >
                Create Operator
              </button>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === "register" && registrationEnabled && (
              <div>
                <label className="block text-xs font-medium text-px-muted mb-1.5">Operator Name</label>
                <input
                  className="px-input"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Security Analyst"
                />
              </div>
            )}
            <div>
              <label className="block text-xs font-medium text-px-muted mb-1.5">Email</label>
              <input
                type="email"
                className="px-input"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="operator@poleaxe.local"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-px-muted mb-1.5">Password</label>
              <input
                type="password"
                className="px-input"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••"
              />
            </div>

            {mode === "login" && mfaRequired && (
              <div className="p-3.5 rounded-lg bg-px-elevated border border-px-accent/40 space-y-2">
                <label className="flex items-center gap-1.5 text-xs font-semibold text-px-accent">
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
              {loading
                ? "Authenticating..."
                : mfaRequired
                ? "Verify MFA & Sign In"
                : mode === "login"
                ? "Sign In to Workbench"
                : "Create Operator Account"}
            </button>
          </form>

          <div className="pt-4 border-t border-px-border flex items-center gap-2 text-[11px] text-px-muted">
            <Lock className="w-3.5 h-3.5 text-px-accent shrink-0" />
            <span>HttpOnly cookie • Revocable JWT • TOTP MFA • Tamper-evident audit chain.</span>
          </div>
        </div>
      </section>
    </div>
  );
}
