"use client";
import React, { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  CheckCircle2,
  Crosshair,
  ExternalLink,
  Grid,
  Layers,
  Play,
  RefreshCw,
  Search,
  ShieldCheck,
  Sparkles,
  XCircle,
} from "lucide-react";
import {
  CoverageMatrixResponse,
  HuntCandidate,
  IntelligenceCluster,
  apiFetch,
  bulkDecideHuntApprovals,
  correlateIntelligence,
  decideHuntApproval,
  getCoverageMatrix,
  listHuntCandidates,
  listIntelligenceClusters,
  runHunt,
  getTacticalPlan,
  TacticalPlanResponse,
} from "@/lib/api";
import { ConfidenceBadge, SeverityBadge, StatusBadge } from "@/components/ui/Badges";

const PAGE_SIZE = 25;

export default function HuntWorkbenchPage() {
  const [projects, setProjects] = useState<any[]>([]);
  const [tacticalPlan, setTacticalPlan] = useState<TacticalPlanResponse | null>(null);
  const [projectId, setProjectId] = useState<string>("");
  const [activeTab, setActiveTab] = useState<"candidates" | "clusters" | "coverage">("candidates");

  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [riskClassFilter, setRiskClassFilter] = useState<string>("all");
  const [scopeFilter, setScopeFilter] = useState<string>("in_scope");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [page, setPage] = useState<number>(1);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);

  const [candidates, setCandidates] = useState<HuntCandidate[]>([]);
  const [clusters, setClusters] = useState<IntelligenceCluster[]>([]);
  const [coverage, setCoverage] = useState<CoverageMatrixResponse | null>(null);

  const [loading, setLoading] = useState<boolean>(false);
  const [runningHunt, setRunningHunt] = useState<boolean>(false);
  const [correlating, setCorrelating] = useState<boolean>(false);
  const [bulkBusy, setBulkBusy] = useState<boolean>(false);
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
      setSelectedIds([]);
    } catch (e: any) {
      setError(e.message || "Failed to load Hunt & Intelligence data.");
    } finally {
      setLoading(false);
    }
  }, [projectId, severityFilter, riskClassFilter, scopeFilter]);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    setPage(1);
    setSelectedIds([]);
  }, [activeTab, searchQuery, severityFilter, riskClassFilter, scopeFilter, projectId]);

  const handleRunHunt = async () => {
    if (!projectId) return;
    setRunningHunt(true);
    setError("");
    setMessage("");
    try {
      await runHunt(projectId, { include_low_to_critical: true });
      setMessage("Hunt Mode cycle completed. Refreshed candidates, clusters, and coverage.");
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
      const res = await decideHuntApproval(projectId, candidateId, decision, undefined, autoExecute);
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

  const handleBulkAction = async (decision: "approve" | "reject", autoExecute: boolean) => {
    if (!projectId || selectedIds.length === 0) return;
    setBulkBusy(true);
    setError("");
    setMessage("");
    try {
      const res = await bulkDecideHuntApprovals(projectId, selectedIds, decision, autoExecute);
      if (res?.job_ids && res.job_ids.length > 0) {
        setLastJobId(String(res.job_ids[0]));
        setMessage(`Bulk processed ${res.processed} candidate(s) and dispatched ${res.job_ids.length} batched job(s).`);
      } else {
        setMessage(`Bulk ${decision} completed for ${res.processed} candidate(s).`);
      }
      setSelectedIds([]);
      await refreshAll();
    } catch (e: any) {
      setError(e.message || "Bulk action failed.");
    } finally {
      setBulkBusy(false);
    }
  };

  const riskClasses = useMemo(
    () => Array.from(new Set(candidates.map((c) => c.risk_class).filter(Boolean))),
    [candidates]
  );

  const q = searchQuery.trim().toLowerCase();
  const filteredCandidates = useMemo(() => {
    if (!q) return candidates;
    return candidates.filter(
      (c) =>
        (c.title || "").toLowerCase().includes(q) ||
        (c.target || "").toLowerCase().includes(q) ||
        (c.summary || "").toLowerCase().includes(q)
    );
  }, [candidates, q]);

  const filteredClusters = useMemo(() => {
    if (!q) return clusters;
    return clusters.filter(
      (c) => (c.title || "").toLowerCase().includes(q) || (c.summary || "").toLowerCase().includes(q)
    );
  }, [clusters, q]);

  const filteredCells = useMemo(() => {
    const cells = coverage?.cells || [];
    if (!q) return cells;
    return cells.filter(
      (c) =>
        (c.host || "").toLowerCase().includes(q) ||
        (c.risk_class || "").toLowerCase().includes(q)
    );
  }, [coverage, q]);

  const totalItems =
    activeTab === "candidates"
      ? filteredCandidates.length
      : activeTab === "clusters"
      ? filteredClusters.length
      : filteredCells.length;
  const totalPages = Math.max(1, Math.ceil(totalItems / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const startIdx = (safePage - 1) * PAGE_SIZE;

  const pageCandidates = filteredCandidates.slice(startIdx, startIdx + PAGE_SIZE);
  const pageClusters = filteredClusters.slice(startIdx, startIdx + PAGE_SIZE);
  const pageCells = filteredCells.slice(startIdx, startIdx + PAGE_SIZE);

  const avgCoverage =
    coverage?.overall_coverage_pct !== undefined
      ? coverage.overall_coverage_pct
      : coverage && coverage.cells.length > 0
      ? Math.round(
          coverage.cells.reduce((acc, item) => acc + Number(item.coverage_pct || 0), 0) / coverage.cells.length
        )
      : 0;

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const toggleSelectPage = () => {
    const pageIds = pageCandidates.map((c) => c.id);
    const allSelected = pageIds.length > 0 && pageIds.every((id) => selectedIds.includes(id));
    if (allSelected) {
      setSelectedIds((prev) => prev.filter((id) => !pageIds.includes(id)));
    } else {
      setSelectedIds((prev) => Array.from(new Set([...prev, ...pageIds])));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-px-accent font-semibold">
            <Crosshair className="w-3.5 h-3.5" /> Hunt &amp; Intelligence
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
            className="px-input w-auto min-w-[220px] pr-8 text-xs py-2"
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

      {/* Interactive Tab Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <button
          type="button"
          onClick={() => setActiveTab("candidates")}
          className={`px-card p-4 flex items-center justify-between text-left transition ${
            activeTab === "candidates" ? "border-px-accent ring-1 ring-px-accent/40 bg-px-elevated/60" : "hover:border-px-accent/40"
          }`}
        >
          <div>
            <div className="text-xs text-px-muted">Hunt Candidates</div>
            <div className="font-display text-2xl font-bold mt-1">{candidates.length}</div>
          </div>
          <Crosshair className="w-5 h-5 text-px-accent" />
        </button>

        <button
          type="button"
          onClick={() => setActiveTab("clusters")}
          className={`px-card p-4 flex items-center justify-between text-left transition ${
            activeTab === "clusters" ? "border-px-accent ring-1 ring-px-accent/40 bg-px-elevated/60" : "hover:border-px-accent/40"
          }`}
        >
          <div>
            <div className="text-xs text-px-muted">Intelligence Clusters</div>
            <div className="font-display text-2xl font-bold mt-1">{clusters.length}</div>
          </div>
          <Layers className="w-5 h-5 text-px-info" />
        </button>

        <button
          type="button"
          onClick={() => setActiveTab("coverage")}
          className={`px-card p-4 flex items-center justify-between text-left transition ${
            activeTab === "coverage" ? "border-px-accent ring-1 ring-px-accent/40 bg-px-elevated/60" : "hover:border-px-accent/40"
          }`}
        >
          <div>
            <div className="text-xs text-px-muted">Granular Coverage</div>
            <div className="font-display text-2xl font-bold mt-1">{avgCoverage}%</div>
          </div>
          <Grid className="w-5 h-5 text-px-success" />
        </button>
      </div>

      {tacticalPlan && (
        <section className="px-card p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="font-semibold text-base">3-Lane Tactical Strike Plan</h2>
              <p className="text-xs text-px-muted">Orthogonal evidence confidence, honest severity, and same-eTLD+1 chain predicates.</p>
            </div>
            <div className="flex flex-wrap gap-2 text-xs font-mono">
              <span className="px-2.5 py-1 rounded bg-px-elevated border border-px-border">Low/Med Wins: {tacticalPlan.counts.verified_low_medium_wins}</span>
              <span className="px-2.5 py-1 rounded bg-px-elevated border border-px-border">Validation Probes: {tacticalPlan.counts.targeted_validation_probes}</span>
              <span className="px-2.5 py-1 rounded bg-px-elevated border border-px-border">Chain Candidates: {tacticalPlan.counts.verified_chain_candidates}</span>
            </div>
          </div>
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {(
              [
                ["verified_low_medium_wins", "Verified Low/Medium Wins"],
                ["targeted_validation_probes", "Targeted Validation Probes"],
                ["verified_chain_candidates", "Verified Chain Candidates"],
              ] as const
            ).map(([laneKey, laneTitle]) => {
              const items = tacticalPlan.lanes[laneKey] || [];
              return (
                <div key={laneKey} className="p-3.5 rounded-lg bg-px-bg border border-px-border space-y-2.5">
                  <div className="text-xs font-semibold text-px-accent uppercase tracking-wide">{laneTitle}</div>
                  {items.length === 0 ? (
                    <div className="text-xs text-px-muted">No items in this lane yet.</div>
                  ) : (
                    items.slice(0, 6).map((it) => {
                      const act = it.recommended_action || ({} as any);
                      const href = act.url
                        ? `/validation?url=${encodeURIComponent(act.url)}&method=${encodeURIComponent(act.method || "GET")}&mode=${encodeURIComponent(act.kind || "single")}`
                        : "/scanning";
                      return (
                        <div key={it.id} className="p-2.5 rounded bg-px-card border border-px-border/70 space-y-1.5">
                          <div className="text-xs font-semibold text-px-text">{it.title}</div>
                          <div className="flex flex-wrap gap-1.5 text-[10px] font-mono text-px-muted">
                            <span>conf:{it.evidence_confidence}%</span>
                            <span>•</span>
                            <span>sev:{it.honest_severity}</span>
                            <span>•</span>
                            <span>{it.leverage}</span>
                          </div>
                          {it.evidence_facts?.[0] && <p className="text-[11px] text-px-muted line-clamp-2">{it.evidence_facts[0]}</p>}
                          <Link href={href} className="inline-flex items-center gap-1 text-[11px] font-mono text-px-accent hover:underline">
                            {act.label || "Open Action"} <ExternalLink className="w-3 h-3" />
                          </Link>
                        </div>
                      );
                    })
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* Main Panel */}
      <section className="px-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="relative flex-1 min-w-[220px] max-w-md">
            <Search className="w-3.5 h-3.5 text-px-muted absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              className="px-input pl-8 text-xs py-1.5"
              placeholder={`Search ${activeTab}...`}
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
          </div>

          {activeTab === "candidates" && (
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="px-input !w-auto pr-8 text-xs py-1.5"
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
                className="px-input !w-auto pr-8 text-xs py-1.5"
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
                className="px-input !w-auto pr-8 text-xs py-1.5"
                aria-label="Filter by scope status"
              >
                <option value="all">All Scope Status</option>
                <option value="in_scope">In Scope</option>
                <option value="out_of_scope">Out of Scope</option>
              </select>
            </div>
          )}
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

        {/* Bulk Actions Toolbar for Candidates */}
        {activeTab === "candidates" && pageCandidates.length > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-3 p-3 rounded-lg bg-px-bg border border-px-border text-xs">
            <label className="inline-flex items-center gap-2 cursor-pointer font-medium">
              <input
                type="checkbox"
                checked={pageCandidates.every((c) => selectedIds.includes(c.id))}
                onChange={toggleSelectPage}
              />
              Select Page ({selectedIds.length} selected)
            </label>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={bulkBusy || selectedIds.length === 0}
                onClick={() => handleBulkAction("approve", true)}
                className="px-btn-primary text-xs py-1 px-3"
              >
                <Play className="w-3.5 h-3.5" /> Bulk Approve &amp; Run Batched
              </button>
              <button
                type="button"
                disabled={bulkBusy || selectedIds.length === 0}
                onClick={() => handleBulkAction("reject", false)}
                className="px-btn-danger text-xs py-1 px-3"
              >
                <XCircle className="w-3.5 h-3.5" /> Bulk Reject
              </button>
            </div>
          </div>
        )}

        {/* TAB 1: HUNT CANDIDATES */}
        {activeTab === "candidates" && (
          pageCandidates.length === 0 ? (
            <div className="py-8 text-center text-xs font-mono text-px-muted px-elevated">
              No hunt candidates match the current filter. Run Hunt Mode to generate candidates.
            </div>
          ) : (
            <div className="space-y-2.5">
              {pageCandidates.map((cand) => {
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
                const checked = selectedIds.includes(cand.id);
                return (
                  <div
                    key={cand.id}
                    className={`p-4 rounded-xl border flex flex-col lg:flex-row lg:items-center justify-between gap-4 transition ${
                      checked ? "bg-px-elevated border-px-accent/60" : "bg-px-elevated/75 border-px-border"
                    }`}
                  >
                    <div className="flex items-start gap-3 min-w-0">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleSelect(cand.id)}
                        className="mt-1 shrink-0"
                        aria-label={`Select ${cand.title}`}
                      />
                      <div className="space-y-1.5 min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <SeverityBadge severity={cand.severity} />
                          <StatusBadge status={cand.scope_status || "in_scope"} />
                          <StatusBadge status={cand.approval_status || "allowed"} />
                          {cand.confidence && <ConfidenceBadge confidence={cand.confidence} />}
                          {cand.perspective && (
                            <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-px-info/10 border border-px-info/30 text-px-info">
                              {cand.perspective.replace(/_/g, " ")}
                            </span>
                          )}
                          {cand.risk_class && (
                            <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-px-bg border border-px-border text-px-muted">
                              {cand.risk_class}
                            </span>
                          )}
                        </div>
                        <div className="font-display font-semibold text-sm text-px-text">{cand.title}</div>
                        {cand.target && (
                          <div className="font-mono text-xs text-px-muted truncate">{cand.target}</div>
                        )}
                        {cand.summary && (
                          <p className="text-xs text-px-muted leading-relaxed">{cand.summary}</p>
                        )}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0 pl-6 lg:pl-0">
                      {isPending && (
                        <>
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
                        </>
                      )}
                      {isApproved && (
                        <>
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
                        </>
                      )}
                      {isRejected && (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => handleApproval(cand.id, "approve", false)}
                          className="px-btn-secondary text-xs py-1.5 px-3"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" /> Re-Approve
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )
        )}

        {/* TAB 2: INTELLIGENCE CLUSTERS */}
        {activeTab === "clusters" && (
          pageClusters.length === 0 ? (
            <div className="py-8 text-center text-xs font-mono text-px-muted px-elevated">
              No intelligence clusters available yet. Click Correlate Intel to group signals.
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
              {pageClusters.map((cl) => (
                <div
                  key={cl.id}
                  className="p-4 rounded-xl bg-px-elevated/75 border border-px-border space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={cl.severity || "medium"} />
                      <StatusBadge status={cl.verified ? "Verified" : "unverified"} />
                    </div>
                    <span className="font-mono text-xs font-semibold text-px-accent flex items-center gap-1">
                      <ShieldCheck className="w-3.5 h-3.5" /> Risk Score: {cl.risk_score}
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
          )
        )}

        {/* TAB 3: COVERAGE MATRIX */}
        {activeTab === "coverage" && (
          pageCells.length === 0 ? (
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
                  {pageCells.map((cell, idx) => {
                    const pct = Number(cell.coverage_pct || 0);
                    return (
                      <tr key={`${cell.host}-${cell.risk_class}-${idx}`} className="hover:bg-px-elevated/50">
                        <td className="py-2.5 pr-3 font-mono text-px-text">
                          <div className="truncate max-w-[320px]">{cell.host}</div>
                          {cell.endpoint && (
                            <div className="text-[11px] text-px-muted truncate max-w-[320px]">{cell.endpoint}</div>
                          )}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-px-muted">{cell.risk_class}</td>
                        <td className="py-2.5 px-3 font-mono text-px-muted">
                          {cell.tested_count}/{cell.total_count}
                        </td>
                        <td className="py-2.5 pl-3 text-right">
                          <div className="inline-flex items-center gap-2">
                            <div className="w-20 h-1.5 rounded-full bg-px-bg overflow-hidden border border-px-border">
                              <div
                                className="h-full bg-px-accent rounded-full"
                                style={{ width: `${Math.min(100, Math.max(0, pct))}%` }}
                              />
                            </div>
                            <span className="font-mono font-semibold text-px-text w-10 text-right">{pct}%</span>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )
        )}



        {/* Pagination Controls */}
        {totalItems > PAGE_SIZE && (
          <div className="flex items-center justify-between pt-3 border-t border-px-border text-xs text-px-muted">
            <span>
              Showing {startIdx + 1}–{Math.min(startIdx + PAGE_SIZE, totalItems)} of {totalItems}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={safePage <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="px-btn-secondary py-1 px-2.5 text-xs"
              >
                Prev
              </button>
              <span className="font-mono">
                Page {safePage} / {totalPages}
              </span>
              <button
                type="button"
                disabled={safePage >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="px-btn-secondary py-1 px-2.5 text-xs"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
