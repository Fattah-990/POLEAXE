"use client";
import React, { useEffect, useState } from "react";
import { Archive, CheckCircle2, Download, Eye, ShieldCheck, Trash2, Upload, X } from "lucide-react";
import { apiFetch, deleteEvidence, getApiBase, previewEvidence } from "@/lib/api";

export default function EvidenceManagerPage() {
  const [projects, setProjects] = useState<any[]>([]);
  const [items, setItems] = useState<any[]>([]);
  const [filterProjectId, setFilterProjectId] = useState("");
  const [projectId, setProjectId] = useState("");
  const [title, setTitle] = useState("");
  const [evType, setEvType] = useState("http_exchange");
  const [file, setFile] = useState<File | null>(null);
  const [verifyMsg, setVerifyMsg] = useState<Record<string, boolean>>({});
  const [previewModal, setPreviewModal] = useState<any>(null);
  const [error, setError] = useState("");

  const load = async (projFilter = filterProjectId) => {
    const evUrl = projFilter ? `/evidence?project_id=${projFilter}` : "/evidence";
    const [p, e] = await Promise.all([apiFetch("/projects"), apiFetch(evUrl)]);
    setProjects(p);
    setItems(e);
    if (p.length > 0 && !projectId) setProjectId(p[0].id);
  };

  useEffect(() => {
    load(filterProjectId);
  }, [filterProjectId]);

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file || !projectId) return;
    setError("");
    const fd = new FormData();
    fd.append("title", title || file.name);
    fd.append("evidence_type", evType);
    fd.append("redact_text", "true");
    fd.append("file", file);
    try {
      await apiFetch(`/projects/${projectId}/evidence`, { method: "POST", body: fd });
      setTitle("");
      setFile(null);
      load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const verifyHash = async (id: string) => {
    const res = await apiFetch(`/evidence/${id}/verify`);
    setVerifyMsg((prev) => ({ ...prev, [id]: res.integrity_valid }));
  };

  const openPreview = async (id: string) => {
    setError("");
    try {
      const res = await previewEvidence(id);
      setPreviewModal(res);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleDelete = async (id: string) => {
    setError("");
    try {
      await deleteEvidence(id);
      load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">Evidence Manager</h1>
          <p className="text-sm text-px-muted">
            Centralized artifact repository with automatic SHA-256 integrity hashing, inline redacted preview, and text secret redaction.
          </p>
        </div>
        <select
          className="px-input w-64 pr-8 text-xs"
          value={filterProjectId}
          onChange={(e) => setFilterProjectId(e.target.value)}
        >
          <option value="">All Projects</option>
          {projects.map((p) => (
            <option key={p.id} value={p.id}>{p.name}</option>
          ))}
        </select>
      </div>

      <form onSubmit={handleUpload} className="px-card p-5 grid grid-cols-1 md:grid-cols-5 gap-3 items-end">
        <div>
          <label className="block text-xs text-px-muted mb-1">Project</label>
          <select className="px-input pr-8 text-xs" value={projectId} onChange={(e) => setProjectId(e.target.value)}>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>
        </div>
        <div>
          <label className="block text-xs text-px-muted mb-1">Evidence Title</label>
          <input className="px-input text-xs" required placeholder="Login Response Screenshot" value={title} onChange={(e) => setTitle(e.target.value)} />
        </div>
        <div>
          <label className="block text-xs text-px-muted mb-1">Type</label>
          <select className="px-input pr-8 text-xs" value={evType} onChange={(e) => setEvType(e.target.value)}>
            <option value="http_exchange">HTTP Exchange</option>
            <option value="screenshot">Screenshot</option>
            <option value="raw_output">Raw Scanner Output</option>
            <option value="terminal_log">Terminal Log</option>
            <option value="reproduction_note">Reproduction Note</option>
          </select>
        </div>
        <div>
          <label className="block text-xs text-px-muted mb-1">Artifact File</label>
          <input
            type="file"
            required
            onChange={(e) => setFile(e.target.files?.[0] || null)}
            className="block w-full text-xs text-px-muted file:mr-2 file:py-1.5 file:px-3 file:rounded-lg file:border file:border-px-border file:bg-px-elevated file:text-xs file:font-medium file:text-px-text hover:file:border-px-accent cursor-pointer"
          />
        </div>
        <button type="submit" className="px-btn-primary">
          <Upload className="w-4 h-4" /> Upload &amp; Hash
        </button>
      </form>
      {error && <div className="p-3 rounded-lg bg-px-danger/15 border border-px-danger/35 text-xs text-px-danger">{error}</div>}

      <div className="px-card overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="text-px-muted border-b border-px-border bg-px-elevated/50">
            <tr>
              <th className="p-3">Title &amp; File</th>
              <th className="p-3">Type</th>
              <th className="p-3">Redaction</th>
              <th className="p-3">SHA-256 Integrity Hash</th>
              <th className="p-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-px-border/50">
            {items.map((item) => (
              <tr key={item.id}>
                <td className="p-3">
                  <div className="font-semibold text-px-text">{item.title}</div>
                  <div className="font-mono text-[11px] text-px-muted">
                    {item.filename} ({(item.size_bytes / 1024).toFixed(1)} KB)
                  </div>
                </td>
                <td className="p-3 font-mono text-px-muted">{item.evidence_type}</td>
                <td className="p-3">
                  <span className="px-2 py-0.5 rounded bg-px-success/15 border border-px-success/35 text-px-success font-mono font-medium text-[11px]">
                    {item.redaction_state}
                  </span>
                </td>
                <td className="p-3 font-mono text-[11px] text-px-accent">
                  {item.sha256.slice(0, 24)}...
                  {verifyMsg[item.id] === true && (
                    <span className="ml-2 text-px-success inline-flex items-center gap-1">
                      <CheckCircle2 className="w-3.5 h-3.5" /> Verified
                    </span>
                  )}
                </td>
                <td className="p-3 text-right whitespace-nowrap space-x-1.5">
                  <button onClick={() => openPreview(item.id)} className="px-btn-secondary py-1 px-2 text-[11px]">
                    <Eye className="w-3.5 h-3.5" /> Preview
                  </button>
                  <button onClick={() => verifyHash(item.id)} className="px-btn-secondary py-1 px-2 text-[11px]">
                    <ShieldCheck className="w-3.5 h-3.5" /> Verify
                  </button>
                  <a href={`${getApiBase()}/evidence/${item.id}/download`} className="px-btn-secondary py-1 px-2 text-[11px]">
                    <Download className="w-3.5 h-3.5" /> Download
                  </a>
                  <button onClick={() => handleDelete(item.id)} className="px-btn-danger py-1 px-2 text-[11px]" title="Delete Evidence">
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </td>
              </tr>
            ))}
            {items.length === 0 && (
              <tr>
                <td colSpan={5} className="p-10 text-center text-px-muted">
                  <Archive className="w-8 h-8 mx-auto mb-2 opacity-60" /> No evidence uploaded or captured yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Inline Preview Modal */}
      {previewModal && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4" onClick={() => setPreviewModal(null)}>
          <div className="px-card w-full max-w-4xl max-h-[85vh] flex flex-col overflow-hidden" onClick={(e) => e.stopPropagation()}>
            <div className="p-4 border-b border-px-border flex items-center justify-between gap-2">
              <div>
                <div className="font-semibold text-sm text-px-text">{previewModal.title}</div>
                <div className="font-mono text-[11px] text-px-muted">
                  {previewModal.filename} • {(previewModal.size_bytes / 1024).toFixed(1)} KB
                  {previewModal.truncated ? " (showing first 32 KB)" : ""}
                </div>
              </div>
              <button onClick={() => setPreviewModal(null)} className="p-1.5 rounded hover:bg-px-elevated text-px-muted">
                <X className="w-4 h-4" />
              </button>
            </div>
            <pre className="p-4 font-mono text-xs text-px-text bg-px-bg overflow-auto flex-1 whitespace-pre-wrap">
              {previewModal.content || "(Empty file)"}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
