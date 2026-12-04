"use client";
import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  CheckCircle2,
  Crosshair,
  ExternalLink,
  Grid,
  Layers,
  Play,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  XCircle,
} from "lucide-react";
import {
  CoverageMatrixResponse,
  HuntCandidate,
  IntelligenceCluster,
  correlateIntelligence,
  decideHuntApproval,
  getCoverageMatrix,
  listHuntCandidates,
  listIntelligenceClusters,
  runHunt,
} from "@/lib/api";
import { apiFetch } from "@/lib/api";
import { ConfidenceBadge, SeverityBadge, StatusBadge } from "@/components/ui/Badges";

export default function HuntWorkbenchPage() {
  const [projects, setProjects] = useState<any[]>([]);
  const [projectId, setProjectId] = useState<string>("");

  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [riskClassFilter, setRiskClassFilter] = useState<string>("all");
  const [scopeFilter, setScopeFilter] = useState<string>("in_scope");

  const [candidates, setCandidates] = useState<HuntCandidate[]>([]);
  const [clusters, setClusters] = useState<IntelligenceCluster[]>([]);
  const [coverage, setCoverage] = useState<CoverageMatrixResponse | null>(null);

  const [loading, setLoading] = useState<boolean>(false);
  const [runningHunt, setRunningHunt] = useState<boolean>(false);
  const [correlating, setCorrelating] = useState<boolean>(false);
  const [busyId, setBusyId] = useState<string>("");
  const [message, setMessage] = useState<string>("");
  const [lastJobId, setLastJobId] = useState<string>("");
  const [error, setError] = useState<string>("");

  useEffect(() => {
    apiFetch<any[]>("/projects")
      .then((projs) => {
        setProjects(projs || []);
        if (projs && projs.length > 0) {
          setProjectId((prev) => prev || projs[0].id);
        }
      })
      .catch((e) => setError(e.message));
  }, []);

  const refreshAll = useCallback(async () => {
    if (!projectId) return;
    setLoading(true);
    setError("");
    try {
      const [cands, clusts, cov] = await Promise.all([
        listHuntCandidates(projectId, {
          severity: severityFilter,
          risk_class: riskClassFilter,
          scope_status: scopeFilter,
        }),
        listIntelligenceClusters(projectId),
        getCoverageMatrix(projectId),
      ]);
      setCandidates(cands);
      setClusters(clusts);
      setCoverage(cov);
    } catch (e: any) {
      setError(e.message || "Failed to load Hunt & Intelligence data.");
    } finally {
      setLoading(false);
    }
  }, [projectId, severityFilter, riskClassFilter, scopeFilter]);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  const handleRunHunt = async () => {
    if (!projectId) return;
    setRunningHunt(true);
    setError("");
    setMessage("");
    try {
      await runHunt(projectId, { include_low_to_critical: true });
      setMessage("Hunt Mode cycle completed. Refreshing candidates, clusters, and coverage.");
      await refreshAll();
    } catch (e: any) {
      setError(e.message || "Hunt execution failed.");
    } finally {
      setRunningHunt(false);
    }
  };

  const handleCorrelate = async () => {
    if (!projectId) return;
    setCorrelating(true);
    setError("");
    setMessage("");
    try {
      await correlateIntelligence(projectId);
      setMessage("Intelligence correlation updated.");
      await refreshAll();
    } catch (e: any) {
      setError(e.message || "Intelligence correlation failed.");
    } finally {
      setCorrelating(false);
    }
  };

  const handleApproval = async (
    candidateId: string,
    decision: "approve" | "reject",
    autoExecute: boolean = false
  ) => {
    if (!projectId) return;
    setBusyId(candidateId);
    setError("");
    setMessage("");
    try {
      const res = await decideHuntApproval(
        projectId,
        candidateId,
        decision,
        undefined,
        autoExecute
      );
      if (decision === "approve" && autoExecute) {
        if (res?.job_id) {
          setLastJobId(String(res.job_id));
          setMessage(
            `Approved & queued ${res.dispatched_tool || res.suggested_tool || "job"} (Job ${String(res.job_id).slice(0, 8)}).`
          );
        } else {
          setLastJobId("");
          setMessage(
            `Candidate approved. Execution ${res?.execution_status || "deferred"}${res?.execution_note ? `: ${res.execution_note}` : "."}`
          );
        }
      } else {
        setLastJobId("");
        setMessage(`Candidate ${decision === "approve" ? "approved" : "rejected"}.`);
      }
      await refreshAll();
    } catch (e: any) {
      setError(e.message || "Approval action failed.");
    } finally {
      setBusyId("");
    }
  };

  const riskClasses = Array.from(
    new Set(candidates.map((c) => c.risk_class).filter(Boolean))
  );

  const avgCoverage =
    coverage?.overall_coverage_pct !== undefined
      ? coverage.overall_coverage_pct
      : coverage && coverage.cells.length > 0
      ? Math.round(
          coverage.cells.reduce((acc, item) => acc + Number(item.coverage_pct || 0), 0) /
            coverage.cells.length
        )
      : 0;

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-px-accent font-semibold">
            <Crosshair className="w-3.5 h-3.5" /> v1.0.4 Hunt &amp; Intelligence
          </div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-px-text mt-0.5">
            Hunt Mode &amp; Intelligence Workbench
          </h1>
          <p className="text-sm text-px-muted">
            Multi-severity hunt candidates, human-in-the-loop approvals, correlated intelligence clusters, and coverage gaps.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={projectId}
            onChange={(e) => setProjectId(e.target.value)}
            className="px-input w-auto min-w-[200px] text-xs py-2"
            aria-label="Select Project"
          >
            {projects.length === 0 && <option value="">No projects available</option>}
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>

          <button onClick={refreshAll} disabled={loading || !projectId} className="px-btn-secondary text-xs">
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} /> Sync
          </button>

          <button onClick={handleCorrelate} disabled={correlating || !projectId} className="px-btn-soft text-xs">
            <Sparkles className="w-3.5 h-3.5" /> {correlating ? "Correlating..." : "Correlate Intel"}
          </button>

          <button onClick={handleRunHunt} disabled={runningHunt || !projectId} className="px-btn-primary text-xs">
            <Play className="w-3.5 h-3.5" /> {runningHunt ? "Running Hunt..." : "Launch Hunt"}
          </button>
        </div>
      </div>

      {message && (
        <div className="p-3 rounded-lg bg-px-success/15 border border-px-success/35 text-xs text-px-success flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" /> {message}
        </div>
      )}
      {error && (
        <div className="p-3 rounded-lg bg-px-danger/15 border border-px-danger/35 text-xs text-px-danger">
          {error}
        </div>
      )}

      {/* Summary Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="px-card p-4 flex items-center justify-between">
          <div>
            <div className="text-xs text-px-muted">Hunt Candidates</div>
            <div className="font-display text-2xl font-bold mt-1">{candidates.length}</div>
          </div>
          <Crosshair className="w-5 h-5 text-px-accent" />
        </div>
        <div className="px-card p-4 flex items-center justify-between">
          <div>
            <div className="text-xs text-px-muted">Intelligence Clusters</div>
            <div className="font-display text-2xl font-bold mt-1">{clusters.length}</div>
          </div>
          <Layers className="w-5 h-5 text-px-info" />
        </div>
        <div className="px-card p-4 flex items-center justify-between">
          <div>
            <div className="text-xs text-px-muted">Granular Coverage</div>
            <div className="font-display text-2xl font-bold mt-1">{avgCoverage}%</div>
          </div>
          <Grid className="w-5 h-5 text-px-success" />
        </div>
      </div>

      {/* Section 1: Hunt Candidates & Human-in-the-Loop Approval */}
      <section className="px-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-lg font-semibold text-px-text">
              Hunt Candidates &amp; Human Approval
            </h2>
            <p className="text-xs text-px-muted">
              Evaluates low through critical findings across policy scope and approval gates.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="px-input w-auto text-xs py-1.5"
              aria-label="Filter by severity"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>

            <select
              value={riskClassFilter}
              onChange={(e) => setRiskClassFilter(e.target.value)}
              className="px-input w-auto text-xs py-1.5"
              aria-label="Filter by risk class"
            >
              <option value="all">All Risk Classes</option>
              {riskClasses.map((rc) => (
                <option key={rc} value={rc}>
                  {rc}
                </option>
              ))}
            </select>

            <select
              value={scopeFilter}
              onChange={(e) => setScopeFilter(e.target.value)}
              className="px-input w-auto text-xs py-1.5"
              aria-label="Filter by scope status"
            >
              <option value="all">All Scope Status</option>
              <option value="in_scope">In Scope</option>
              <option value="out_of_scope">Out of Scope</option>
            </select>
          </div>
        </div>

        {lastJobId && (
          <div className="p-3 rounded-xl bg-px-success/10 border border-px-success/30 flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-mono text-px-text">
              Execution queued in worker (Job ID: {lastJobId.slice(0, 8)}...)
            </span>
            <Link
              href={`/monitor?job=${lastJobId}`}
              className="px-btn-primary text-xs py-1 px-2.5 inline-flex items-center gap-1.5"
            >
              <ExternalLink className="w-3.5 h-3.5" /> Open in Execution Monitor
            </Link>
          </div>
        )}

        {candidates.length === 0 ? (
          <div className="py-8 text-center text-xs font-mono text-px-muted px-elevated">
            No hunt candidates match the current filter. Run Hunt Mode to generate candidates.
          </div>
        ) : (
          <div className="space-y-2.5">
            {candidates.map((cand) => {
              const scopeLower = (cand.scope_status || "").toLowerCase();
              const isInScope = ["allowed", "in_scope", "in-scope", "pass"].includes(scopeLower);
              const statusLower = (cand.approval_status || "").toLowerCase();
              const isPending =
                isInScope &&
                (cand.requires_approval ||
                  statusLower === "pending" ||
                  statusLower === "requires_approval") &&
                statusLower !== "approved" &&
                statusLower !== "rejected" &&
                statusLower !== "blocked";
              const isApproved = isInScope && statusLower === "approved";
              const isRejected = isInScope && statusLower === "rejected";
              const isBusy = busyId === cand.id;
              return (
                <div
                  key={cand.id}
                  className="p-4 rounded-xl bg-px-elevated/75 border border-px-border flex flex-col lg:flex-row lg:items-center justify-between gap-4"
                >
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={cand.severity} />
                      <StatusBadge status={cand.scope_status || "in_scope"} />
                      <StatusBadge status={cand.approval_status || "allowed"} />
                      {cand.confidence && <ConfidenceBadge confidence={cand.confidence} />}
                      {cand.risk_class && (
                        <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-px-bg border border-px-border text-px-muted">
                          {cand.risk_class}
                        </span>
                      )}
                    </div>
                    <div className="font-display font-semibold text-sm text-px-text">
                      {cand.title}
                    </div>
                    {cand.target && (
                      <div className="font-mono text-xs text-px-muted truncate">{cand.target}</div>
                    )}
                    {cand.summary && (
                      <p className="text-xs text-px-muted leading-relaxed">{cand.summary}</p>
                    )}
                  </div>

                  {isPending && (
                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleApproval(cand.id, "approve", true)}
                        className="px-btn-primary text-xs py-1.5 px-3"
                      >
                        <Play className="w-3.5 h-3.5" /> Approve &amp; Run
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleApproval(cand.id, "approve", false)}
                        className="px-btn-secondary text-xs py-1.5 px-3"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" /> Approve
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleApproval(cand.id, "reject", false)}
                        className="px-btn-danger text-xs py-1.5 px-3"
                      >
                        <XCircle className="w-3.5 h-3.5" /> Reject
                      </button>
                    </div>
                  )}

                  {isApproved && (
                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleApproval(cand.id, "approve", true)}
                        className="px-btn-primary text-xs py-1.5 px-3"
                      >
                        <Play className="w-3.5 h-3.5" /> Run Now
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleApproval(cand.id, "reject", false)}
                        className="px-btn-danger text-xs py-1.5 px-3"
                      >
                        <XCircle className="w-3.5 h-3.5" /> Reject
                      </button>
                    </div>
                  )}

                  {isRejected && (
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleApproval(cand.id, "approve", false)}
                        className="px-btn-secondary text-xs py-1.5 px-3"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" /> Re-Approve
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Lower Grid: Intelligence Clusters & Granular Coverage Matrix */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {/* Section 2: Intelligence Clusters */}
        <section className="px-card p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="font-display text-lg font-semibold text-px-text">
                Intelligence Clusters
              </h2>
              <p className="text-xs text-px-muted">
                Correlated signals across tools with risk scoring and verification status.
              </p>
            </div>
            <ShieldCheck className="w-5 h-5 text-px-accent" />
          </div>

          {clusters.length === 0 ? (
            <div className="py-8 text-center text-xs font-mono text-px-muted px-elevated">
              No intelligence clusters available yet. Click Correlate Intel to group signals.
            </div>
          ) : (
            <div className="space-y-3">
              {clusters.map((cl) => (
                <div
                  key={cl.id}
                  className="p-4 rounded-xl bg-px-elevated/75 border border-px-border space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={cl.severity || "medium"} />
                      <StatusBadge status={cl.verified ? "Verified" : "unverified"} />
                    </div>
                    <span className="font-mono text-xs font-semibold text-px-accent">
                      Risk Score: {cl.risk_score}
                    </span>
                  </div>
                  <div className="font-display font-semibold text-sm text-px-text">{cl.title}</div>
                  {cl.summary && <p className="text-xs text-px-muted">{cl.summary}</p>}
                  {cl.sources && cl.sources.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {cl.sources.map((src) => (
                        <span
                          key={src}
                          className="font-mono text-[11px] px-2 py-0.5 rounded bg-px-bg border border-px-border text-px-muted"
                        >
                          {src}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Section 3: Granular Coverage Matrix */}
        <section className="px-card p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="font-display text-lg font-semibold text-px-text">
                Granular Coverage Matrix
              </h2>
              <p className="text-xs text-px-muted">
                Test coverage and gaps across hosts, endpoints, and risk classes.
              </p>
            </div>
            <Grid className="w-5 h-5 text-px-success" />
          </div>

          {!coverage || coverage.cells.length === 0 ? (
            <div className="py-8 text-center text-xs font-mono text-px-muted px-elevated">
              No coverage matrix cells recorded for this project yet.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-px-border text-px-muted font-mono">
                    <th className="py-2.5 pr-3">Host / Endpoint</th>
                    <th className="py-2.5 px-3">Risk Class</th>
                    <th className="py-2.5 px-3">Tested</th>
                    <th className="py-2.5 pl-3 text-right">Coverage</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-px-border">
                  {coverage.cells.map((cell, idx) => {
                    const pct = Number(cell.coverage_pct || 0);
                    return (
                      <tr key={`${cell.host}-${cell.risk_class}-${idx}`} className="hover:bg-px-elevated/50">
                        <td className="py-2.5 pr-3 font-mono text-px-text">
                          <div className="truncate max-w-[220px]">{cell.host}</div>
                          {cell.endpoint && (
                            <div className="text-[11px] text-px-muted truncate max-w-[220px]">
                              {cell.endpoint}
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-px-muted">{cell.risk_class}</td>
                        <td className="py-2.5 px-3 font-mono text-px-muted">
                          {cell.tested_count}/{cell.total_count}
                        </td>
                        <td className="py-2.5 pl-3 text-right">
                          <div className="inline-flex items-center gap-2">
                            <div className="w-16 h-1.5 rounded-full bg-px-bg overflow-hidden border border-px-border">
                              <div
                                className="h-full bg-px-accent rounded-full"
                                style={{ width: `${Math.min(100, Math.max(0, pct))}%` }}
                              />
                            </div>
                            <span className="font-mono font-semibold text-px-text w-10 text-right">
                              {pct}%
                            </span>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
