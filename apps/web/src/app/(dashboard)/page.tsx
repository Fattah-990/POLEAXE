"use client";
import React, { useEffect, useState } from "react";
import Link from "next/link";
import { Activity, FolderKanban, Radar, ShieldAlert, ShieldCheck, Terminal, ArrowRight, RefreshCw } from "lucide-react";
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
    return <div className="p-8 text-sm text-px-muted">Loading live control plane telemetry...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">Operational Dashboard</h1>
          <p className="text-sm text-px-muted">Real-time control plane metrics across authorized security assessments.</p>
        </div>
        <button onClick={load} className="px-btn-secondary text-xs">
          <RefreshCw className="w-3.5 h-3.5" /> Refresh Telemetry
        </button>
      </div>

      {error && <div className="p-3 rounded-lg bg-px-danger/15 border border-px-danger/40 text-xs text-px-danger">{error}</div>}

      {data && (
        <>
          {/* KPI Grid */}
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
            <div className="px-card p-5">
              <div className="flex items-center justify-between text-px-muted text-xs">
                <span>Active Projects</span>
                <FolderKanban className="w-4 h-4 text-px-accent" />
              </div>
              <div className="text-3xl font-bold mt-2">{data.projects_total}</div>
              <div className="text-xs text-px-muted mt-1">
                Active: {data.projects_by_status.Active || 0} • Ready: {data.projects_by_status.Ready || 0} • Draft: {data.projects_by_status.Draft || 0}
              </div>
            </div>

            <div className="px-card p-5">
              <div className="flex items-center justify-between text-px-muted text-xs">
                <span>Scope &amp; Asset Health</span>
                <ShieldCheck className="w-4 h-4 text-px-success" />
              </div>
              <div className="text-3xl font-bold mt-2">{data.scope_health.assets_total}</div>
              <div className="text-xs text-px-muted mt-1">
                Inclusions: {data.scope_health.inclusions} • Exclusions: {data.scope_health.exclusions} • In-Scope: {data.scope_health.assets_in_scope}
              </div>
            </div>

            <div className="px-card p-5">
              <div className="flex items-center justify-between text-px-muted text-xs">
                <span>Execution Jobs</span>
                <Terminal className="w-4 h-4 text-px-warning" />
              </div>
              <div className="text-3xl font-bold mt-2">{(data.jobs_summary.Running || 0) + (data.jobs_summary.Queued || 0)}</div>
              <div className="text-xs text-px-muted mt-1">
                Completed: {data.jobs_summary.Completed || 0} • Failed: {data.jobs_summary.Failed || 0} • Blocked: {data.jobs_summary.Blocked || 0}
              </div>
            </div>

            <div className="px-card p-5">
              <div className="flex items-center justify-between text-px-muted text-xs">
                <span>Total Findings</span>
                <ShieldAlert className="w-4 h-4 text-px-danger" />
              </div>
              <div className="text-3xl font-bold mt-2">
                {Object.values(data.findings_severity).reduce((a: number, b: any) => a + Number(b), 0)}
              </div>
              <div className="text-xs text-px-muted mt-1">
                Crit: <span className="text-red-400">{data.findings_severity.critical}</span> • High:{" "}
                <span className="text-orange-400">{data.findings_severity.high}</span> • Med:{" "}
                <span className="text-amber-300">{data.findings_severity.medium}</span>
              </div>
            </div>
          </div>

          {/* Quick Actions */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            {[
              { href: "/projects", title: "Manage Projects & Scope", desc: "Define targets, exclusions & RoE", icon: FolderKanban },
              { href: "/recon", title: "Run Reconnaissance", desc: "Subfinder, Amass & Katana GUI", icon: Radar },
              { href: "/findings", title: "Review Findings", desc: "Triage severity & confidence", icon: ShieldAlert },
              { href: "/reports", title: "Export Pentest Report", desc: "PDF, HTML, Markdown & JSON", icon: Activity },
            ].map((item) => {
              const Icon = item.icon;
              return (
                <Link key={item.href} href={item.href} className="px-card p-4 hover:border-px-accent/60 transition group">
                  <div className="flex items-center justify-between">
                    <Icon className="w-5 h-5 text-px-accent" />
                    <ArrowRight className="w-4 h-4 text-px-muted group-hover:text-px-accent transition" />
                  </div>
                  <div className="font-semibold text-sm mt-3">{item.title}</div>
                  <div className="text-xs text-px-muted mt-0.5">{item.desc}</div>
                </Link>
              );
            })}
          </div>

          {/* Two Column Lower Section */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="px-card p-5 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="font-semibold">Recent Execution Jobs</h2>
                <Link href="/monitor" className="text-xs text-px-accent hover:underline">
                  Open Monitor →
                </Link>
              </div>
              {data.active_jobs.length === 0 ? (
                <p className="text-xs text-px-muted py-6 text-center">No jobs executed yet. Start from Reconnaissance or Scanning.</p>
              ) : (
                <div className="space-y-2">
                  {data.active_jobs.map((j: any) => (
                    <Link
                      key={j.id}
                      href={`/monitor?job=${j.id}`}
                      className="flex items-center justify-between p-3 rounded-lg bg-px-elevated/60 border border-px-border hover:border-px-accent/40"
                    >
                      <div>
                        <div className="font-mono text-xs font-semibold text-px-text">{j.tool_key}</div>
                        <div className="text-[11px] text-px-muted font-mono">{j.id.slice(0, 12)}</div>
                      </div>
                      <StatusBadge status={j.status} />
                    </Link>
                  ))}
                </div>
              )}
            </div>

            <div className="px-card p-5 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="font-semibold">Audit Activity Feed</h2>
                <Link href="/settings" className="text-xs text-px-accent hover:underline">
                  Full Audit Log →
                </Link>
              </div>
              {data.recent_activity.length === 0 ? (
                <p className="text-xs text-px-muted py-6 text-center">No audit events recorded yet.</p>
              ) : (
                <div className="space-y-2 max-h-72 overflow-y-auto">
                  {data.recent_activity.map((a: any) => (
                    <div key={a.id} className="flex items-center justify-between text-xs p-2.5 rounded-lg bg-px-bg border border-px-border">
                      <div className="min-w-0">
                        <span className="font-mono text-px-accent">{a.action}</span>
                        {a.target_ref && <span className="text-px-muted ml-2 truncate">{a.target_ref}</span>}
                      </div>
                      <span className="text-[11px] text-px-muted shrink-0 ml-2">
                        {new Date(a.timestamp).toLocaleTimeString()}
                      </span>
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
