"use client";
import React from "react";
import { AlertTriangle, CheckCircle2, Clock, ShieldAlert, ShieldCheck, XCircle, Info, Lock } from "lucide-react";

export function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || "info").toLowerCase();
  const styles: Record<string, string> = {
    critical: "bg-px-danger/15 text-px-danger border-px-danger/35",
    high: "bg-px-brand/15 text-px-brand border-px-brand/35",
    medium: "bg-px-warning/15 text-px-warning border-px-warning/35",
    low: "bg-px-info/15 text-px-info border-px-info/35",
    info: "bg-px-elevated text-px-muted border-px-border",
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
    Completed: { cls: "bg-px-success/15 text-px-success border-px-success/35", icon: <CheckCircle2 className="w-3 h-3" /> },
    Confirmed: { cls: "bg-px-success/15 text-px-success border-px-success/35", icon: <ShieldCheck className="w-3 h-3" /> },
    Verified: { cls: "bg-px-success/15 text-px-success border-px-success/35", icon: <ShieldCheck className="w-3 h-3" /> },
    Active: { cls: "bg-px-info/15 text-px-info border-px-info/35", icon: <CheckCircle2 className="w-3 h-3" /> },
    Ready: { cls: "bg-px-info/15 text-px-info border-px-info/35", icon: <ShieldCheck className="w-3 h-3" /> },
    Running: { cls: "bg-px-info/15 text-px-info border-px-info/35 animate-pulse", icon: <Clock className="w-3 h-3" /> },
    Queued: { cls: "bg-px-warning/15 text-px-warning border-px-warning/35", icon: <Clock className="w-3 h-3" /> },
    "Needs Review": { cls: "bg-px-warning/15 text-px-warning border-px-warning/35", icon: <AlertTriangle className="w-3 h-3" /> },
    Draft: { cls: "bg-px-elevated text-px-muted border-px-border", icon: <Info className="w-3 h-3" /> },
    Failed: { cls: "bg-px-danger/15 text-px-danger border-px-danger/35", icon: <XCircle className="w-3 h-3" /> },
    Blocked: { cls: "bg-px-danger/15 text-px-danger border-px-danger/35", icon: <ShieldAlert className="w-3 h-3" /> },
    Cancelled: { cls: "bg-px-elevated text-px-muted border-px-border", icon: <XCircle className="w-3 h-3" /> },
    "Timed Out": { cls: "bg-px-brand/15 text-px-brand border-px-brand/35", icon: <Clock className="w-3 h-3" /> },
    in_scope: { cls: "bg-px-success/15 text-px-success border-px-success/35", icon: <CheckCircle2 className="w-3 h-3" /> },
    out_of_scope: { cls: "bg-px-danger/15 text-px-danger border-px-danger/35", icon: <XCircle className="w-3 h-3" /> },
    excluded: { cls: "bg-px-danger/15 text-px-danger border-px-danger/35", icon: <XCircle className="w-3 h-3" /> },
    unverified: { cls: "bg-px-warning/15 text-px-warning border-px-warning/35", icon: <AlertTriangle className="w-3 h-3" /> },
    allowed: { cls: "bg-px-success/15 text-px-success border-px-success/35", icon: <CheckCircle2 className="w-3 h-3" /> },
    requires_approval: { cls: "bg-px-warning/15 text-px-warning border-px-warning/35", icon: <Lock className="w-3 h-3" /> },
    denied: { cls: "bg-px-danger/15 text-px-danger border-px-danger/35", icon: <XCircle className="w-3 h-3" /> },
  };
  const cfg = map[status] || { cls: "bg-px-elevated text-px-muted border-px-border", icon: <Info className="w-3 h-3" /> };
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md border text-xs font-medium ${cfg.cls}`}>
      {cfg.icon}
      {status.replace(/_/g, " ")}
    </span>
  );
}

export function ConfidenceBadge({ confidence }: { confidence: string }) {
  const c = (confidence || "medium").toLowerCase();
  const cls =
    c === "high" || c === "verified"
      ? "text-px-success border-px-success/35 bg-px-success/10"
      : c === "low" || c === "inferred"
      ? "text-px-muted border-px-border bg-px-elevated"
      : "text-px-warning border-px-warning/35 bg-px-warning/10";
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded border text-xs font-medium capitalize ${cls}`}>
      Conf: {c}
    </span>
  );
}
