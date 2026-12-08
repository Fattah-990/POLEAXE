"use client";
import React, { useEffect, useState } from "react";
import Link from "next/link";
import { AlertTriangle, FolderKanban, Plus, ShieldCheck, Trash2 } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { StatusBadge } from "@/components/ui/Badges";

export default function ProjectsPage() {
  const [projects, setProjects] = useState<any[]>([]);
  const [showCreate, setShowCreate] = useState(false);
  const [form, setForm] = useState({
    name: "",
    target_organization: "",
    assessment_type: "Web Application Pentest",
    authorization_ref: "",
    authorization_confirmed: false,
    rules_of_engagement: "",
    description: "",
  });
  const [error, setError] = useState("");
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const load = () => apiFetch("/projects").then(setProjects).catch((e) => setError(e.message));
  useEffect(() => {
    load();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    try {
      await apiFetch("/projects", { method: "POST", body: JSON.stringify(form) });
      setShowCreate(false);
      setForm({
        name: "",
        target_organization: "",
        assessment_type: "Web Application Pentest",
        authorization_ref: "",
        authorization_confirmed: false,
        rules_of_engagement: "",
        description: "",
      });
      load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleDelete = async (p: any) => {
    setError("");
    setDeletingId(p.id);
    try {
      await apiFetch(`/projects/${p.id}`, { method: "DELETE" });
      setProjects((prev) => prev.filter((item) => item.id !== p.id));
      setConfirmDeleteId(null);
    } catch (err: any) {
      setError(err?.message || "Failed to delete project");
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">Projects &amp; Scope</h1>
          <p className="text-sm text-px-muted">Every scan, asset, finding, and evidence artifact is bound to an authorized project.</p>
        </div>
        <button onClick={() => setShowCreate(!showCreate)} className="px-btn-primary">
          <Plus className="w-4 h-4" /> New Assessment Project
        </button>
      </div>

      {showCreate && (
        <form onSubmit={handleCreate} className="px-card p-6 space-y-4">
          <h2 className="font-semibold text-lg">Create Authorized Assessment Project</h2>
          <div className="p-3 rounded-lg bg-px-warning/15 border border-px-warning/35 text-xs text-px-warning flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            Adding a target to POLEAXE does not grant legal permission. Document your written authorization reference and Rules of Engagement.
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs text-px-muted mb-1">Project Name *</label>
              <input className="px-input" required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Q4 External Web Assessment" />
            </div>
            <div>
              <label className="block text-xs text-px-muted mb-1">Target Organization</label>
              <input className="px-input" value={form.target_organization} onChange={(e) => setForm({ ...form, target_organization: e.target.value })} placeholder="Acme Corp" />
            </div>
            <div>
              <label className="block text-xs text-px-muted mb-1">Assessment Type</label>
              <select className="px-input" value={form.assessment_type} onChange={(e) => setForm({ ...form, assessment_type: e.target.value })}>
                <option>Web Application Pentest</option>
                <option>External Infrastructure</option>
                <option>Bug Bounty Program</option>
                <option>API Security Assessment</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-px-muted mb-1">Authorization Reference / Ticket / Program URL</label>
              <input className="px-input" value={form.authorization_ref} onChange={(e) => setForm({ ...form, authorization_ref: e.target.value })} placeholder="SOW-2026-014 / Bugcrowd Policy" />
            </div>
          </div>

          <div>
            <label className="block text-xs text-px-muted mb-1">Rules of Engagement &amp; Constraints</label>
            <textarea rows={2} className="px-input" value={form.rules_of_engagement} onChange={(e) => setForm({ ...form, rules_of_engagement: e.target.value })} placeholder="Max 15 req/sec, no DoS, testing window 08:00-20:00 UTC..." />
          </div>

          <label className="inline-flex items-center gap-2 text-xs text-px-text cursor-pointer">
            <input type="checkbox" checked={form.authorization_confirmed} onChange={(e) => setForm({ ...form, authorization_confirmed: e.target.checked })} />
            I confirm written authorization is in place for the targets that will be added to this project.
          </label>

          {error && <div className="text-xs text-px-danger">{error}</div>}
          <div className="flex gap-3">
            <button type="submit" className="px-btn-primary">Create Project</button>
            <button type="button" onClick={() => setShowCreate(false)} className="px-btn-secondary">Cancel</button>
          </div>
        </form>
      )}

      {error && !showCreate && (
        <div className="p-3 rounded-lg bg-px-danger/15 border border-px-danger/40 text-xs text-px-danger">
          {error}
        </div>
      )}

      {projects.length === 0 ? (
        <div className="px-card p-12 text-center space-y-2">
          <FolderKanban className="w-10 h-10 text-px-muted mx-auto" />
          <div className="font-semibold">No Projects Created</div>
          <p className="text-xs text-px-muted">Create your first project to define authorized scope rules and launch tools.</p>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {projects.map((p) => (
            <div key={p.id} className="px-card p-5 hover:border-px-accent/60 transition flex flex-col justify-between gap-4">
              <Link href={`/projects/${p.id}`} className="space-y-2 block">
                <div className="flex items-start justify-between gap-2">
                  <h3 className="font-semibold text-base text-px-text hover:text-px-accent transition">{p.name}</h3>
                  <StatusBadge status={p.status} />
                </div>
                <div className="text-xs text-px-muted">{p.target_organization || "Unspecified Org"} • {p.assessment_type}</div>
                {p.authorization_ref && (
                  <div className="text-xs font-mono text-px-accent/90 flex items-center gap-1.5">
                    <ShieldCheck className="w-3.5 h-3.5" /> Auth: {p.authorization_ref}
                  </div>
                )}
              </Link>
              {confirmDeleteId === p.id ? (
                <div className="pt-3 border-t border-px-border flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="text-px-danger font-medium">Delete project &amp; all data?</span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={deletingId === p.id}
                      onClick={() => handleDelete(p)}
                      className="px-btn-danger py-1 px-2.5 text-xs"
                    >
                      {deletingId === p.id ? "Deleting..." : "Confirm Delete"}
                    </button>
                    <button
                      type="button"
                      disabled={deletingId === p.id}
                      onClick={() => setConfirmDeleteId(null)}
                      className="px-btn-secondary py-1 px-2.5 text-xs"
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              ) : (
                <div className="pt-3 border-t border-px-border flex items-center justify-between gap-2 text-[11px] text-px-muted">
                  <span>{p.authorization_confirmed ? "Authorization Confirmed" : "Authorization Pending"}</span>
                  <div className="flex items-center gap-3">
                    <button
                      type="button"
                      onClick={() => setConfirmDeleteId(p.id)}
                      className="inline-flex items-center gap-1 text-px-muted hover:text-px-danger transition"
                      title="Delete project"
                    >
                      <Trash2 className="w-3.5 h-3.5" /> Delete
                    </button>
                    <Link href={`/projects/${p.id}`} className="text-px-accent font-medium hover:underline">
                      Open Workspace →
                    </Link>
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
