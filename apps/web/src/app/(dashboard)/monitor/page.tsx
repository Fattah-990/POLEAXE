"use client";
import React, { Suspense, useEffect, useRef, useState } from "react";
import { useSearchParams } from "next/navigation";
import { OctagonX, RefreshCw, Terminal } from "lucide-react";
import { apiFetch, getApiBase, getJobTelemetry } from "@/lib/api";
import { StatusBadge } from "@/components/ui/Badges";

const TERMINAL_STATUSES = new Set(["Completed", "Failed", "Cancelled", "Timed Out", "Blocked"]);

function MonitorContent() {
  const searchParams = useSearchParams();
  const requestedJobId = searchParams.get("job") || "";

  const [jobs, setJobs] = useState<any[]>([]);
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [selectedJobId, setSelectedJobId] = useState<string>(requestedJobId);
  const [selectedJob, setSelectedJob] = useState<any>(null);
  const [events, setEvents] = useState<any[]>([]);
  const [telemetry, setTelemetry] = useState<any>(null);
  const logEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (requestedJobId) {
      setSelectedJobId(requestedJobId);
    }
  }, [requestedJobId]);

  const loadJobs = async () => {
    try {
      const list = await apiFetch<any[]>("/jobs");
      setJobs(list || []);
      setSelectedJobId((prev) => {
        if (prev && list.some((j) => j.id === prev)) return prev;
        if (requestedJobId && list.some((j) => j.id === requestedJobId)) return requestedJobId;
        return list.length > 0 ? list[0].id : "";
      });
    } catch {
      /* ignore */
    }
  };

  useEffect(() => {
    loadJobs();
    const t = setInterval(loadJobs, 6000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    if (!selectedJobId) return;
    let cancelled = false;
    let es: EventSource | null = null;

    const loadDetail = async () => {
      try {
        setTelemetry(null);
        const [jobData, evData, telData] = await Promise.all([
          apiFetch(`/jobs/${selectedJobId}`),
          apiFetch(`/jobs/${selectedJobId}/events`),
          getJobTelemetry(selectedJobId).catch(() => null),
        ]);
        if (cancelled) return;
        setSelectedJob(jobData);
        setEvents(evData || []);
        setTelemetry(telData);

        if (!TERMINAL_STATUSES.has(jobData.status) && typeof EventSource !== "undefined") {
          es = new EventSource(`${getApiBase()}/jobs/${selectedJobId}/stream`, { withCredentials: true });
          es.onmessage = (msg) => {
            try {
              const ev = JSON.parse(msg.data);
              setEvents((prev) => (prev.some((x) => x.seq === ev.seq) ? prev : [...prev, ev]));
            } catch {
              /* ignore */
            }
          };
          es.addEventListener("done", () => {
            apiFetch(`/jobs/${selectedJobId}`).then((d) => !cancelled && setSelectedJob(d)).catch(() => {});
            getJobTelemetry(selectedJobId).then((t) => !cancelled && setTelemetry(t)).catch(() => {});
            loadJobs();
            es?.close();
          });
          es.onerror = () => {
            es?.close();
          };
        }
      } catch {
        /* ignore */
      }
    };

    loadDetail();
    return () => {
      cancelled = true;
      es?.close();
    };
  }, [selectedJobId]);

  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [events.length]);

  const cancelJob = async (id: string) => {
    await apiFetch(`/jobs/${id}/cancel`, { method: "POST" });
    await loadJobs();
    if (selectedJobId === id) {
      const fresh = await apiFetch(`/jobs/${id}`).catch(() => null);
      if (fresh) setSelectedJob(fresh);
    }
  };

  const filteredJobs = statusFilter === "all" ? jobs : jobs.filter((j) => j.status === statusFilter);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold">Execution Monitor &amp; Advanced Terminal</h1>
          <p className="text-sm text-px-muted">
            Transparent, redacted live command &amp; SSE log stream from isolated non-root execution workers. No arbitrary host shell.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            className="px-input !w-auto pr-8 text-xs py-1.5"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Filter jobs by status"
          >
            <option value="all">All Statuses ({jobs.length})</option>
            <option value="Running">Running</option>
            <option value="Queued">Queued</option>
            <option value="Completed">Completed</option>
            <option value="Timed Out">Timed Out</option>
            <option value="Failed">Failed</option>
            <option value="Blocked">Blocked</option>
            <option value="Cancelled">Cancelled</option>
          </select>
          <button onClick={loadJobs} className="px-btn-secondary text-xs">
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="px-card p-4 space-y-2 max-h-[620px] overflow-y-auto">
          <div className="text-xs font-semibold text-px-muted uppercase px-1 pb-2">
            Job Queue &amp; History ({filteredJobs.length})
          </div>
          {filteredJobs.map((j) => (
            <button
              key={j.id}
              onClick={() => setSelectedJobId(j.id)}
              className={`w-full text-left p-3 rounded-lg border transition ${
                selectedJobId === j.id
                  ? "bg-px-elevated border-px-accent ring-1 ring-px-accent/40"
                  : "bg-px-bg/60 border-px-border hover:border-px-accent/40"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-bold text-px-text">{j.tool_key}</span>
                <StatusBadge status={j.status} />
              </div>
              <div className="font-mono text-[11px] text-px-muted mt-1 truncate">
                {(j.targets || []).length > 1
                  ? `${j.targets[0]} (+${j.targets.length - 1} more)`
                  : (j.targets || []).join(", ")}
              </div>
              <div className="text-[10px] text-px-muted mt-1">{new Date(j.created_at).toLocaleString()}</div>
            </button>
          ))}
          {filteredJobs.length === 0 && <div className="py-10 text-center text-xs text-px-muted">No jobs match this filter.</div>}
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
                    Targets: <strong className="text-px-text">{(selectedJob.targets || []).length}</strong> • Assets Added:{" "}
                    <strong className="text-px-text">{selectedJob.assets_found_count}</strong> • Findings Added:{" "}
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
                <div className="max-h-28 overflow-y-auto pr-1">
                  <code className="font-mono text-xs text-px-text break-all">{selectedJob.command_preview}</code>
                </div>
              </div>

              {selectedJob.error_message && (
                <div className="p-3 rounded-lg bg-px-danger/15 border border-px-danger/40 text-xs text-px-danger font-mono">
                  {selectedJob.error_message}
                </div>
              )}

                          {telemetry && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 p-3.5 bg-px-elevated/30 border border-px-border rounded-lg text-xs font-mono">
                <div className="p-2.5 rounded bg-px-bg border border-px-border space-y-1">
                  <div className="text-px-accent font-semibold">L4 Egress Gateway Telemetry</div>
                  <pre className="text-[11px] text-px-muted overflow-x-auto whitespace-pre-wrap">{JSON.stringify(telemetry.l4_egress || {}, null, 2)}</pre>
                </div>
                <div className="p-2.5 rounded bg-px-bg border border-px-border space-y-1">
                  <div className="text-px-accent font-semibold">L7 HTTP Telemetry</div>
                  <pre className="text-[11px] text-px-muted overflow-x-auto whitespace-pre-wrap">{JSON.stringify(telemetry.l7_http || {}, null, 2)}</pre>
                </div>
              </div>
            )}
            <div className="bg-px-bg border border-px-border rounded-lg p-4 h-[380px] overflow-y-auto font-mono text-xs space-y-1">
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
                <div ref={logEndRef} />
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

export default function MonitorPage() {
  return (
    <Suspense fallback={<div className="p-8 font-mono text-xs text-px-muted">Loading execution monitor...</div>}>
      <MonitorContent />
    </Suspense>
  );
}
