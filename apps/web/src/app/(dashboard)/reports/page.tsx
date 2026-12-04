"use client";
import React, { useEffect, useState } from "react";
import { Download, FileText, Plus } from "lucide-react";
import { apiFetch, getApiBase } from "@/lib/api";

export default function ReportsPage() {
  const [projects, setProjects] = useState<any[]>([]);
  const [reports, setReports] = useState<any[]>([]);
  const [projectId, setProjectId] = useState("");
  const [title, setTitle] = useState("Penetration Testing Technical Report");
  const [reportType, setReportType] = useState("Technical Report");
  const [format, setFormat] = useState("pdf");
  const [version, setVersion] = useState("1.0");
  const [summary, setSummary] = useState("");
  const [methodology, setMethodology] = useState("");
  const [projectFindings, setProjectFindings] = useState<any[]>([]);
  const [selectedFindingIds, setSelectedFindingIds] = useState<string[]>([]);
  const [generating, setGenerating] = useState(false);

  const load = async () => {
    const [p, r] = await Promise.all([apiFetch("/projects"), apiFetch("/reports")]);
    setProjects(p);
    setReports(r);
    if (p.length > 0 && !projectId) setProjectId(p[0].id);
  };

  useEffect(() => {
    load();
  }, []);

  useEffect(() => {
    if (!projectId) return;
    apiFetch(`/projects/${projectId}/findings`)
      .then((rows) => {
        setProjectFindings(rows || []);
        setSelectedFindingIds([]);
      })
      .catch(() => setProjectFindings([]));
  }, [projectId]);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!projectId) return;
    setGenerating(true);
    try {
      await apiFetch(`/projects/${projectId}/reports`, {
        method: "POST",
        body: JSON.stringify({
          title,
          report_type: reportType,
          version,
          format,
          executive_summary: summary,
          methodology_notes: methodology,
          selected_finding_ids: selectedFindingIds,
        }),
      });
      load();
    } finally {
      setGenerating(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Report Builder &amp; Exports</h1>
        <p className="text-sm text-px-muted">
          Compile scope rules, verified findings, remediation advice, and SHA-256 evidence hashes into client-ready PDF, HTML, Markdown, JSON, or CSV reports.
        </p>
      </div>

      <form onSubmit={handleGenerate} className="px-card p-6 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-5 gap-4">
          <div>
            <label className="block text-xs text-px-muted mb-1">Project</label>
            <select className="px-input" value={projectId} onChange={(e) => setProjectId(e.target.value)}>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs text-px-muted mb-1">Report Template</label>
            <select
              className="px-input"
              value={reportType}
              onChange={(e) => {
                const val = e.target.value;
                setReportType(val);
                if (val.toLowerCase().includes("bounty")) {
                  setFormat("md");
                }
              }}
            >
              <option value="Technical Report">Technical Pentest Report</option>
              <option value="Bug Bounty Submission (HackerOne)">Bug Bounty (HackerOne MD)</option>
              <option value="Bug Bounty Submission (Bugcrowd)">Bug Bounty (Bugcrowd MD)</option>
              <option value="Bug Bounty Submission (Intigriti)">Bug Bounty (Intigriti MD)</option>
            </select>
          </div>
          <div>
            <label className="block text-xs text-px-muted mb-1">Report Title</label>
            <input className="px-input" required value={title} onChange={(e) => setTitle(e.target.value)} />
          </div>
          <div>
            <label className="block text-xs text-px-muted mb-1">Export Format</label>
            <select className="px-input font-mono uppercase" value={format} onChange={(e) => setFormat(e.target.value)}>
              <option value="pdf">PDF (Final Report)</option>
              <option value="html">HTML (Interactive Report)</option>
              <option value="md">Markdown (.md)</option>
              <option value="json">JSON (Structured)</option>
              <option value="csv">CSV (Spreadsheet)</option>
            </select>
          </div>
          <div>
            <label className="block text-xs text-px-muted mb-1">Version</label>
            <input className="px-input font-mono" value={version} onChange={(e) => setVersion(e.target.value)} />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs text-px-muted mb-1">Executive Summary Narrative</label>
            <textarea rows={3} className="px-input" value={summary} onChange={(e) => setSummary(e.target.value)} placeholder="High-level risk posture, top priorities, and business impact..." />
          </div>
          <div>
            <label className="block text-xs text-px-muted mb-1">Methodology &amp; Constraints Notes</label>
            <textarea rows={3} className="px-input" value={methodology} onChange={(e) => setMethodology(e.target.value)} placeholder="OWASP WSTG / NIST SP 800-115 testing approach..." />
          </div>
        </div>

        {projectFindings.length > 0 && (
          <div className="p-3 rounded-lg bg-px-elevated border border-px-border space-y-2">
            <div className="text-xs font-medium text-px-muted">
              Select Specific Findings to Include ({selectedFindingIds.length === 0 ? `All ${projectFindings.length}` : `${selectedFindingIds.length} selected`})
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5 max-h-36 overflow-y-auto text-xs">
              {projectFindings.map((f) => {
                const checked = selectedFindingIds.includes(f.id);
                return (
                  <label key={f.id} className="inline-flex items-center gap-2 cursor-pointer truncate">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        setSelectedFindingIds((prev) =>
                          checked ? prev.filter((x) => x !== f.id) : [...prev, f.id]
                        )
                      }
                    />
                    <span className="font-mono uppercase text-[10px] text-px-accent">[{f.severity}]</span>
                    <span className="truncate text-px-text">{f.title}</span>
                  </label>
                );
              })}
            </div>
          </div>
        )}

        <button type="submit" disabled={generating || !projectId} className="px-btn-primary">
          <Plus className="w-4 h-4" /> {generating ? "Compiling Report..." : "Generate Report"}
        </button>
      </form>

      <div className="px-card overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="text-px-muted border-b border-px-border bg-px-elevated/50">
            <tr>
              <th className="p-3">Report Title</th>
              <th className="p-3">Format</th>
              <th className="p-3">Findings</th>
              <th className="p-3">SHA-256</th>
              <th className="p-3 text-right">Download</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-px-border/50">
            {reports.map((r) => (
              <tr key={r.id}>
                <td className="p-3 font-semibold">{r.title} <span className="text-px-muted font-mono">v{r.version}</span></td>
                <td className="p-3 font-mono uppercase text-px-accent">{r.format}</td>
                <td className="p-3">{r.finding_count}</td>
                <td className="p-3 font-mono text-[11px] text-px-muted">{r.sha256.slice(0, 20)}...</td>
                <td className="p-3 text-right">
                  <a href={`${getApiBase()}/reports/${r.id}/download`} className="px-btn-secondary py-1 px-2.5 text-[11px]">
                    <Download className="w-3.5 h-3.5" /> Download
                  </a>
                </td>
              </tr>
            ))}
            {reports.length === 0 && (
              <tr>
                <td colSpan={5} className="p-10 text-center text-px-muted">
                  <FileText className="w-8 h-8 mx-auto mb-2 opacity-60" /> No reports generated yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
