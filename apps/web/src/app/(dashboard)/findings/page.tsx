"use client";
import React, { useEffect, useState } from "react";
import { Plus, ShieldAlert } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { ConfidenceBadge, SeverityBadge, StatusBadge } from "@/components/ui/Badges";

const WORKFLOW_STATUSES = ["New", "Needs Review", "Confirmed", "False Positive", "Fixed", "Accepted Risk", "Retest Required"];

export default function FindingsPage() {
  const [projects, setProjects] = useState<any[]>([]);
  const [findings, setFindings] = useState<any[]>([]);
  const [showAdd, setShowAdd] = useState(false);
  const [form, setForm] = useState({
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
  });

  const load = async () => {
    const [p, f] = await Promise.all([apiFetch("/projects"), apiFetch("/findings")]);
    setProjects(p);
    setFindings(f);
    if (p.length > 0 && !form.project_id) setForm((prev) => ({ ...prev, project_id: p[0].id }));
  };

  useEffect(() => {
    load();
  }, []);

  const createFinding = async (e: React.FormEvent) => {
    e.preventDefault();
    await apiFetch(`/projects/${form.project_id}/findings`, { method: "POST", body: JSON.stringify(form) });
    setShowAdd(false);
    load();
  };

  const updateStatus = async (id: string, status: string) => {
    await apiFetch(`/findings/${id}`, { method: "PATCH", body: JSON.stringify({ status }) });
    load();
  };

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

      {showAdd && (
        <form onSubmit={createFinding} className="px-card p-6 space-y-4">
          <h2 className="font-semibold">Record Verified Finding</h2>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <select className="px-input" value={form.project_id} onChange={(e) => setForm({ ...form, project_id: e.target.value })}>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
            <input className="px-input md:col-span-2" required placeholder="Finding Title (e.g., Reflected XSS on /search)" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />
            <select className="px-input" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </select>
            <select className="px-input" value={form.confidence} onChange={(e) => setForm({ ...form, confidence: e.target.value })}>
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

      {findings.length === 0 ? (
        <div className="px-card p-12 text-center space-y-2">
          <ShieldAlert className="w-10 h-10 text-px-muted mx-auto" />
          <div className="font-semibold">No Findings Recorded Yet</div>
          <p className="text-xs text-px-muted">Run Nuclei scanning or log manually validated vulnerabilities above.</p>
        </div>
      ) : (
        <div className="space-y-3">
          {findings.map((f) => (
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
                  <select
                    className="px-input py-1 text-xs w-40"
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
