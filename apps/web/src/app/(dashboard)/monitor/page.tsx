"use client";
import React, { useEffect, useState } from "react";
import { OctagonX, RefreshCw, Terminal } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { StatusBadge } from "@/components/ui/Badges";

export default function MonitorPage() {
  const [jobs, setJobs] = useState<any[]>([]);
  const [selectedJob, setSelectedJob] = useState<any>(null);
  const [events, setEvents] = useState<any[]>([]);

  const loadJobs = async () => {
    const list = await apiFetch("/jobs");
    setJobs(list);
    if (!selectedJob && list.length > 0) setSelectedJob(list[0]);
  };

  useEffect(() => {
    loadJobs();
    const t = setInterval(loadJobs, 4000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    if (!selectedJob?.id) return;
    const poll = () => {
      apiFetch(`/jobs/${selectedJob.id}`).then(setSelectedJob).catch(() => {});
      apiFetch(`/jobs/${selectedJob.id}/events`).then(setEvents).catch(() => {});
    };
    poll();
    const timer = setInterval(poll, 2000);
    return () => clearInterval(timer);
  }, [selectedJob?.id]);

  const cancelJob = async (id: string) => {
    await apiFetch(`/jobs/${id}/cancel`, { method: "POST" });
    loadJobs();
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold">Execution Monitor &amp; Advanced Terminal</h1>
          <p className="text-sm text-px-muted">
            Transparent, redacted live command &amp; log stream from isolated non-root execution workers. No arbitrary host shell.
          </p>
        </div>
        <button onClick={loadJobs} className="px-btn-secondary text-xs">
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="px-card p-4 space-y-2 max-h-[600px] overflow-y-auto">
          <div className="text-xs font-semibold text-px-muted uppercase px-1 pb-2">Job Queue &amp; History</div>
          {jobs.map((j) => (
            <button
              key={j.id}
              onClick={() => setSelectedJob(j)}
              className={`w-full text-left p-3 rounded-lg border transition ${
                selectedJob?.id === j.id
                  ? "bg-px-elevated border-px-accent"
                  : "bg-px-bg/60 border-px-border hover:border-px-accent/40"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-bold text-px-text">{j.tool_key}</span>
                <StatusBadge status={j.status} />
              </div>
              <div className="font-mono text-[11px] text-px-muted mt-1 truncate">{(j.targets || []).join(", ")}</div>
              <div className="text-[10px] text-px-muted mt-1">{new Date(j.created_at).toLocaleString()}</div>
            </button>
          ))}
          {jobs.length === 0 && <div className="py-10 text-center text-xs text-px-muted">No jobs queued yet.</div>}
        </div>

        <div className="lg:col-span-2 px-card p-5 space-y-4">
          {selectedJob ? (
            <>
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-px-border pb-3">
                <div>
                  <div className="flex items-center gap-2">
                    <Terminal className="w-4 h-4 text-px-accent" />
                    <span className="font-mono font-bold">{selectedJob.tool_key}</span>
                    <StatusBadge status={selectedJob.status} />
                  </div>
                  <div className="text-xs text-px-muted mt-1">
                    Assets Added: <strong className="text-px-text">{selectedJob.assets_found_count}</strong> • Findings Added:{" "}
                    <strong className="text-px-text">{selectedJob.findings_found_count}</strong>
                  </div>
                </div>
                {(selectedJob.status === "Running" || selectedJob.status === "Queued") && (
                  <button onClick={() => cancelJob(selectedJob.id)} className="px-btn-danger text-xs">
                    <OctagonX className="w-4 h-4" /> Emergency Stop / Cancel
                  </button>
                )}
              </div>

              <div className="p-3 rounded-lg bg-px-bg border border-px-border">
                <div className="text-[10px] uppercase text-px-accent font-semibold mb-1">Redacted Command Preview</div>
                <code className="font-mono text-xs text-px-text break-all">{selectedJob.command_preview}</code>
              </div>

              {selectedJob.error_message && (
                <div className="p-3 rounded-lg bg-px-danger/15 border border-px-danger/40 text-xs text-px-danger font-mono">
                  {selectedJob.error_message}
                </div>
              )}

              <div className="bg-px-bg border border-px-border rounded-lg p-4 h-[360px] overflow-y-auto font-mono text-xs space-y-1">
                {events.map((ev) => (
                  <div key={ev.seq} className="flex gap-2">
                    <span className="text-px-muted shrink-0">[{String(ev.seq).padStart(3, "0")}]</span>
                    <span
                      className={
                        ev.event_type === "stderr"
                          ? "text-px-danger"
                          : ev.event_type === "status" || ev.event_type === "system"
                          ? "text-px-accent"
                          : "text-px-text"
                      }
                    >
                      {ev.payload}
                    </span>
                  </div>
                ))}
                {events.length === 0 && <div className="text-px-muted">Waiting for worker output...</div>}
              </div>
            </>
          ) : (
            <div className="py-20 text-center text-xs text-px-muted">Select a job to inspect live execution logs.</div>
          )}
        </div>
      </div>
    </div>
  );
}
