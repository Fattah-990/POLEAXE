"use client";
import React from "react";
import { AlertTriangle, CheckCircle2, Clock, ShieldAlert, ShieldCheck, XCircle, Info } from "lucide-react";

export function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || "info").toLowerCase();
  const styles: Record<string, string> = {
    critical: "bg-red-500/15 text-red-400 border-red-500/40",
    high: "bg-orange-500/15 text-orange-400 border-orange-500/40",
    medium: "bg-amber-400/15 text-amber-300 border-amber-400/40",
    low: "bg-sky-400/15 text-sky-300 border-sky-400/40",
    info: "bg-violet-400/15 text-violet-300 border-violet-400/40",
  };
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md border text-xs font-semibold uppercase tracking-wide ${styles[s] || styles.info}`}>
      <ShieldAlert className="w-3 h-3" />
      {s}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const map: Record<string, { cls: string; icon: React.ReactNode }> = {
    Completed: { cls: "bg-emerald-400/15 text-emerald-300 border-emerald-400/40", icon: <CheckCircle2 className="w-3 h-3" /> },
    Confirmed: { cls: "bg-emerald-400/15 text-emerald-300 border-emerald-400/40", icon: <ShieldCheck className="w-3 h-3" /> },
    Active: { cls: "bg-sky-400/15 text-sky-300 border-sky-400/40", icon: <CheckCircle2 className="w-3 h-3" /> },
    Ready: { cls: "bg-sky-400/15 text-sky-300 border-sky-400/40", icon: <ShieldCheck className="w-3 h-3" /> },
    Running: { cls: "bg-sky-400/15 text-sky-300 border-sky-400/40 animate-pulse", icon: <Clock className="w-3 h-3" /> },
    Queued: { cls: "bg-amber-400/15 text-amber-300 border-amber-400/40", icon: <Clock className="w-3 h-3" /> },
    "Needs Review": { cls: "bg-amber-400/15 text-amber-300 border-amber-400/40", icon: <AlertTriangle className="w-3 h-3" /> },
    Draft: { cls: "bg-slate-400/15 text-slate-300 border-slate-400/40", icon: <Info className="w-3 h-3" /> },
    Failed: { cls: "bg-red-500/15 text-red-400 border-red-500/40", icon: <XCircle className="w-3 h-3" /> },
    Blocked: { cls: "bg-red-500/15 text-red-400 border-red-500/40", icon: <ShieldAlert className="w-3 h-3" /> },
    Cancelled: { cls: "bg-slate-500/15 text-slate-400 border-slate-500/40", icon: <XCircle className="w-3 h-3" /> },
    "Timed Out": { cls: "bg-orange-500/15 text-orange-400 border-orange-500/40", icon: <Clock className="w-3 h-3" /> },
    in_scope: { cls: "bg-emerald-400/15 text-emerald-300 border-emerald-400/40", icon: <CheckCircle2 className="w-3 h-3" /> },
    excluded: { cls: "bg-red-500/15 text-red-400 border-red-500/40", icon: <XCircle className="w-3 h-3" /> },
    unverified: { cls: "bg-amber-400/15 text-amber-300 border-amber-400/40", icon: <AlertTriangle className="w-3 h-3" /> },
  };
  const cfg = map[status] || { cls: "bg-px-elevated text-px-muted border-px-border", icon: <Info className="w-3 h-3" /> };
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md border text-xs font-medium ${cfg.cls}`}>
      {cfg.icon}
      {status}
    </span>
  );
}

export function ConfidenceBadge({ confidence }: { confidence: string }) {
  const c = (confidence || "medium").toLowerCase();
  const cls =
    c === "high"
      ? "text-emerald-300 border-emerald-400/30 bg-emerald-400/10"
      : c === "low"
      ? "text-slate-300 border-slate-500/30 bg-slate-500/10"
      : "text-amber-300 border-amber-400/30 bg-amber-400/10";
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded border text-xs font-medium capitalize ${cls}`}>
      Conf: {c}
    </span>
  );
}
