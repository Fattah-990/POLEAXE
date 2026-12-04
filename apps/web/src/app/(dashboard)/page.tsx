"use client";
import React, { useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity,
  Crosshair,
  FolderKanban,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  ArrowRight,
  RefreshCw,
} from "lucide-react";
import { apiFetch } from "@/lib/api";
import { StatusBadge } from "@/components/ui/Badges";

export default function DashboardPage() {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = () => {
    setLoading(true);
    apiFetch("/dashboard/overview")
      .then((d) => {
        setData(d);
        setError("");
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, []);

  if (loading && !data) {
    return (
      <div className="p-8 font-mono text-xs text-px-muted">
        Loading live control plane telemetry...
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-px-text">
            Operational Dashboard
          </h1>
          <p className="text-sm text-px-muted">
            Real-time control plane metrics across authorized security assessments.
          </p>
        </div>
        <button onClick={load} className="px-btn-secondary text-xs">
          <RefreshCw className="w-3.5 h-3.5" /> Refresh Telemetry
        </button>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-px-danger/15 border border-px-danger/40 text-xs text-px-danger">
          {error}
        </div>
      )}

      {data && (
        <>
          {/* KPI Grid */}
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
            <div className="px-card p-5">
              <div className="flex items-center justify-between text-px-muted text-xs font-medium">
                <span>Active Projects</span>
                <FolderKanban className="w-4 h-4 text-px-accent" />
              </div>
              <div className="font-display text-3xl font-bold mt-2 text-px-text">
                {data.projects_total}
              </div>
              <div className="text-xs text-px-muted mt-1.5 font-mono">
                Active: {data.projects_by_status?.Active || 0} • Ready: {data.projects_by_status?.Ready || 0} • Draft:{" "}
                {data.projects_by_status?.Draft || 0}
              </div>
            </div>

            <div className="px-card p-5">
              <div className="flex items-center justify-between text-px-muted text-xs font-medium">
                <span>Scope &amp; Asset Health</span>
                <ShieldCheck className="w-4 h-4 text-px-success" />
              </div>
              <div className="font-display text-3xl font-bold mt-2 text-px-text">
                {data.scope_health?.assets_total ?? 0}
              </div>
              <div className="text-xs text-px-muted mt-1.5 font-mono">
                Rules: {data.scope_health?.inclusions ?? 0} Inc / {data.scope_health?.exclusions ?? 0} Exc • In-Scope:{" "}
                {data.scope_health?.assets_in_scope ?? 0}
              </div>
            </div>

            <div className="px-card p-5">
              <div className="flex items-center justify-between text-px-muted text-xs font-medium">
                <span>Active / Queued Jobs</span>
                <Terminal className="w-4 h-4 text-px-warning" />
              </div>
              <div className="font-display text-3xl font-bold mt-2 text-px-text">
                {(data.jobs_summary?.Running || 0) + (data.jobs_summary?.Queued || 0)}
              </div>
              <div className="text-xs text-px-muted mt-1.5 font-mono">
                Done: {data.jobs_summary?.Completed || 0} • Fail: {data.jobs_summary?.Failed || 0} • Blocked:{" "}
                {data.jobs_summary?.Blocked || 0}
              </div>
            </div>

            <div className="px-card p-5">
              <div className="flex items-center justify-between text-px-muted text-xs font-medium">
                <span>Total Findings</span>
                <ShieldAlert className="w-4 h-4 text-px-danger" />
              </div>
              <div className="font-display text-3xl font-bold mt-2 text-px-text">
                {Object.values(data.findings_severity || {}).reduce((a: number, b: any) => a + Number(b), 0)}
              </div>
              <div className="text-xs text-px-muted mt-1.5 font-mono">
                C:<span className="text-px-danger font-semibold">{data.findings_severity?.critical ?? 0}</span> • H:
                <span className="text-px-brand font-semibold">{data.findings_severity?.high ?? 0}</span> • M:
                <span className="text-px-warning font-semibold">{data.findings_severity?.medium ?? 0}</span> • L:
                <span className="text-px-info font-semibold">{data.findings_severity?.low ?? 0}</span> • I:
                <span>{data.findings_severity?.info ?? 0}</span>
              </div>
            </div>
          </div>

          {/* Quick Actions */}
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-3">
            {[
              { href: "/projects", title: "Manage Projects & Scope", desc: "Define targets, exclusions & RoE", cta: "Manage", icon: FolderKanban },
              { href: "/recon", title: "Run Reconnaissance", desc: "Subfinder, Amass & Katana GUI", cta: "Recon", icon: Radar },
              { href: "/hunt", title: "Hunt & Intelligence", desc: "Candidates, clusters & coverage", cta: "Open Hunt", icon: Crosshair },
              { href: "/findings", title: "Review Findings", desc: "Triage severity & confidence", cta: "Review", icon: ShieldAlert },
              { href: "/reports", title: "Export Pentest Report", desc: "PDF, HTML, Markdown & JSON", cta: "Export", icon: Activity },
            ].map((item) => {
              const Icon = item.icon;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className="px-card p-4 hover:border-px-accent/60 transition group flex flex-col justify-between gap-3"
                >
                  <div className="flex items-center justify-between">
                    <span className="p-2 rounded-lg bg-px-elevated border border-px-border text-px-accent">
                      <Icon className="w-4 h-4" />
                    </span>
                    <ArrowRight className="w-4 h-4 text-px-muted group-hover:text-px-accent group-hover:translate-x-0.5 transition" />
                  </div>
                  <div>
                    <div className="font-display font-semibold text-sm text-px-text">{item.title}</div>
                    <div className="text-xs text-px-muted mt-0.5">{item.desc}</div>
                  </div>
                  <div>
                    <span className="px-btn-soft text-xs py-1 px-2.5">+ {item.cta}</span>
                  </div>
                </Link>
              );
            })}
          </div>

          {/* Two Column Lower Section */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="px-card p-5 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="font-display font-semibold text-px-text">Recent Execution Jobs</h2>
                <Link href="/monitor" className="text-xs font-medium text-px-accent hover:underline">
                  Open Monitor →
                </Link>
              </div>
              {(data.active_jobs || []).length === 0 ? (
                <p className="text-xs text-px-muted py-6 text-center font-mono">
                  No jobs executed yet. Start from Reconnaissance, Scanning, or Hunt.
                </p>
              ) : (
                <div className="space-y-2">
                  {data.active_jobs.map((j: any) => (
                    <Link
                      key={j.id}
                      href={`/monitor?job=${j.id}`}
                      className="flex items-center justify-between p-3 rounded-lg bg-px-elevated/80 border border-px-border hover:border-px-accent/50 transition"
                    >
                      <div>
                        <div className="font-mono text-xs font-semibold text-px-text">{j.tool_key}</div>
                        <div className="text-[11px] text-px-muted font-mono">Run_ID: [{String(j.id).slice(0, 12)}]</div>
                      </div>
                      <StatusBadge status={j.status} />
                    </Link>
                  ))}
                </div>
              )}
            </div>

            <div className="px-card p-5 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="font-display font-semibold text-px-text">Audit Activity Feed</h2>
                <Link href="/settings" className="text-xs font-medium text-px-accent hover:underline">
                  Full Audit Log →
                </Link>
              </div>
              {(data.recent_activity || []).length === 0 ? (
                <p className="text-xs text-px-muted py-6 text-center font-mono">
                  No audit events recorded yet.
                </p>
              ) : (
                <div className="space-y-2 max-h-72 overflow-y-auto font-mono text-xs">
                  {data.recent_activity.map((a: any) => (
                    <div
                      key={a.id}
                      className="p-2.5 rounded-lg bg-px-elevated/70 border border-px-border space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] text-px-muted">
                          [{a.timestamp ? new Date(a.timestamp).toLocaleTimeString() : "UTC"}]
                        </span>
                        <span className="text-px-accent font-semibold truncate">{a.action}</span>
                      </div>
                      <div className="text-[11px] text-px-muted truncate">
                        {a.actor}{a.target_ref ? ` • ${a.target_ref}` : ""}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
