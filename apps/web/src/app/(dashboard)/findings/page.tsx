"use client";
import React, { useEffect, useMemo, useState } from "react";
import { AlertTriangle, Plus, Search, ShieldAlert } from "lucide-react";
import { apiFetch, reverifyFindingFix } from "@/lib/api";
import { ConfidenceBadge, SeverityBadge, StatusBadge } from "@/components/ui/Badges";

const WORKFLOW_STATUSES = ["New", "Needs Review", "Confirmed", "False Positive", "Fixed", "Accepted Risk", "Retest Required"];

const EMPTY_FORM = {
  project_id: "",
  title: "",
  severity: "medium",
  confidence: "high",
  affected_asset: "",
  endpoint: "",
  cve: "",
  cwe: "",
  description: "",
  impact: "",
  reproduction_steps: "",
  remediation: "",
};

export default function FindingsPage() {
  const [projects, setProjects] = useState<any[]>([]);
  const [findings, setFindings] = useState<any[]>([]);
  const [filterProjectId, setFilterProjectId] = useState("");
  const [filterSeverity, setFilterSeverity] = useState("all");
  const [filterStatus, setFilterStatus] = useState("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [showAdd, setShowAdd] = useState(false);
  const [error, setError] = useState("");
  const [reverifyMsg, setReverifyMsg] = useState<Record<string, string>>({});
  const [form, setForm] = useState(EMPTY_FORM);

  const load = async (projFilter = filterProjectId) => {
    const fUrl = projFilter ? `/findings?project_id=${projFilter}` : "/findings";
    const [p, f] = await Promise.all([apiFetch("/projects"), apiFetch(fUrl)]);
    setProjects(p);
    setFindings(f);
    if (p.length > 0 && !form.project_id) setForm((prev) => ({ ...prev, project_id: p[0].id }));
  };

  useEffect(() => {
    load(filterProjectId).catch((e) => setError(e.message));
  }, [filterProjectId]);

  const createFinding = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    try {
      await apiFetch(`/projects/${form.project_id}/findings`, { method: "POST", body: JSON.stringify(form) });
      setShowAdd(false);
      setForm((prev) => ({ ...EMPTY_FORM, project_id: prev.project_id }));
      load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const updateStatus = async (id: string, status: string) => {
    setError("");
    try {
      await apiFetch(`/findings/${id}`, { method: "PATCH", body: JSON.stringify({ status }) });
      load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return findings.filter((f) => {
      if (filterSeverity !== "all" && (f.severity || "").toLowerCase() !== filterSeverity) return false;
      if (filterStatus !== "all" && f.status !== filterStatus) return false;
      if (q) {
        const hay = `${f.title} ${f.affected_asset} ${f.endpoint} ${f.cve || ""} ${f.cwe || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, filterSeverity, filterStatus, searchQuery]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">Vulnerability Analysis &amp; Findings</h1>
          <p className="text-sm text-px-muted">
            Severity and confidence are tracked independently. Verify automated hits before marking them Confirmed.
          </p>
        </div>
        <button onClick={() => setShowAdd(!showAdd)} className="px-btn-primary">
          <Plus className="w-4 h-4" /> Log Manual Finding
        </button>
      </div>

      {/* Filter Bar */}
      <div className="px-card p-4 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-3.5 h-3.5 text-px-muted absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            className="px-input pl-8 text-xs py-1.5"
            placeholder="Search findings by title, host, endpoint, CWE/CVE..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
        </div>
        <select className="px-input !w-auto pr-8 text-xs py-1.5" value={filterProjectId} onChange={(e) => setFilterProjectId(e.target.value)}>
          <option value="">All Projects</option>
          {projects.map((p) => (
            <option key={p.id} value={p.id}>{p.name}</option>
          ))}
        </select>
        <select className="px-input !w-auto pr-8 text-xs py-1.5" value={filterSeverity} onChange={(e) => setFilterSeverity(e.target.value)}>
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
        <select className="px-input !w-auto pr-8 text-xs py-1.5" value={filterStatus} onChange={(e) => setFilterStatus(e.target.value)}>
          <option value="all">All Statuses</option>
          {WORKFLOW_STATUSES.map((st) => (
            <option key={st} value={st}>{st}</option>
          ))}
        </select>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-px-danger/15 border border-px-danger/40 text-xs text-px-danger flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" /> {error}
        </div>
      )}

      {showAdd && (
        <form onSubmit={createFinding} className="px-card p-6 space-y-4">
          <h2 className="font-semibold">Record Verified Finding</h2>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <select className="px-input pr-8" value={form.project_id} onChange={(e) => setForm({ ...form, project_id: e.target.value })}>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
            <input className="px-input md:col-span-2" required placeholder="Finding Title (e.g., Reflected XSS on /search)" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />
            <select className="px-input pr-8" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </select>
            <select className="px-input pr-8" value={form.confidence} onChange={(e) => setForm({ ...form, confidence: e.target.value })}>
              <option value="high">High Confidence</option>
              <option value="medium">Medium Confidence</option>
              <option value="low">Low Confidence</option>
            </select>
            <input className="px-input font-mono text-xs" placeholder="CWE-79 / CVE-2025-XXXX" value={form.cwe} onChange={(e) => setForm({ ...form, cwe: e.target.value })} />
            <input className="px-input font-mono text-xs" placeholder="Affected Asset (app.example.test)" value={form.affected_asset} onChange={(e) => setForm({ ...form, affected_asset: e.target.value })} />
            <input className="px-input md:col-span-2 font-mono text-xs" placeholder="Endpoint URL" value={form.endpoint} onChange={(e) => setForm({ ...form, endpoint: e.target.value })} />
          </div>
          <textarea rows={2} className="px-input" placeholder="Technical Description" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
          <textarea rows={2} className="px-input" placeholder="Business & Security Impact" value={form.impact} onChange={(e) => setForm({ ...form, impact: e.target.value })} />
          <textarea rows={2} className="px-input font-mono text-xs" placeholder="Non-destructive Reproduction Steps" value={form.reproduction_steps} onChange={(e) => setForm({ ...form, reproduction_steps: e.target.value })} />
          <textarea rows={2} className="px-input" placeholder="Remediation Guidance" value={form.remediation} onChange={(e) => setForm({ ...form, remediation: e.target.value })} />
          <div className="flex gap-3">
            <button type="submit" className="px-btn-primary">Save Finding</button>
            <button type="button" onClick={() => setShowAdd(false)} className="px-btn-secondary">Cancel</button>
          </div>
        </form>
      )}

      {filtered.length === 0 ? (
        <div className="px-card p-12 text-center space-y-2">
          <ShieldAlert className="w-10 h-10 text-px-muted mx-auto" />
          <div className="font-semibold">No Findings Recorded Yet</div>
          <p className="text-xs text-px-muted">Run Nuclei scanning or log manually validated vulnerabilities above.</p>
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((f) => (
            <div key={f.id} className="px-card p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={f.severity} />
                  <ConfidenceBadge confidence={f.confidence} />
                  <h3 className="font-semibold text-base">{f.title}</h3>
                  {f.cwe && <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-px-elevated text-px-accent">{f.cwe}</span>}
                  {f.cve && <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-px-elevated text-px-warning">{f.cve}</span>}
                </div>
                <div className="flex items-center gap-2">
                  <StatusBadge status={f.status} />
                  {f.verification_spec && (
                    <button
                      type="button"
                      className="px-btn-secondary py-1 px-2.5 text-xs"
                      onClick={async () => {
                        try {
                          const out = await reverifyFindingFix(f.id, { save_evidence: true });
                          setReverifyMsg((prev) => ({ ...prev, [f.id]: `${out.reverify_verdict} -> ${out.finding?.status}` }));
                          await load();
                        } catch (err: any) {
                          setReverifyMsg((prev) => ({ ...prev, [f.id]: err?.message || "Re-verify failed" }));
                        }
                      }}
                    >
                      Re-Verify Fix
                    </button>
                  )}
                  <select
                    className="px-input py-1 pr-8 text-xs w-40"
                    value={f.status}
                    onChange={(e) => updateStatus(f.id, e.target.value)}
                  >
                    {WORKFLOW_STATUSES.map((st) => (
                      <option key={st} value={st}>{st}</option>
                    ))}
                  </select>
                </div>
              </div>
              <div className="text-xs font-mono text-px-muted">
                Asset: <span className="text-px-text">{f.affected_asset || "-"}</span> • Endpoint:{" "}
                <span className="text-px-accent">{f.endpoint || "-"}</span>
              </div>
              {f.description && <p className="text-xs text-px-text/90">{f.description}</p>}
              {reverifyMsg[f.id] && <div className="text-xs font-mono text-px-accent">Re-Verify: {reverifyMsg[f.id]}</div>}
              {f.remediation && (
                <div className="text-xs p-3 rounded-lg bg-px-bg border border-px-border">
                  <span className="text-px-success font-semibold">Remediation: </span>
                  {f.remediation}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
