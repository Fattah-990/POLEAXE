"use client";
import React, { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { CheckCircle2, Plus, ShieldCheck, Trash2, XCircle, FlaskConical } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { StatusBadge } from "@/components/ui/Badges";

export default function ProjectDetailPage() {
  const params = useParams();
  const projectId = String(params.id);
  const [project, setProject] = useState<any>(null);
  const [scopes, setScopes] = useState<any[]>([]);
  const [assets, setAssets] = useState<any[]>([]);
  const [entryType, setEntryType] = useState("domain");
  const [entryValue, setEntryValue] = useState("");
  const [isInclusion, setIsInclusion] = useState(true);
  const [notes, setNotes] = useState("");
  const [testTarget, setTestTarget] = useState("");
  const [testResult, setTestResult] = useState<any>(null);
  const [error, setError] = useState("");

  const load = async () => {
    const [p, s, a] = await Promise.all([
      apiFetch(`/projects/${projectId}`),
      apiFetch(`/projects/${projectId}/scope`),
      apiFetch(`/projects/${projectId}/assets`),
    ]);
    setProject(p);
    setScopes(s);
    setAssets(a);
  };

  useEffect(() => {
    load().catch((e) => setError(e.message));
  }, [projectId]);

  const addScope = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    try {
      await apiFetch(`/projects/${projectId}/scope`, {
        method: "POST",
        body: JSON.stringify({ entry_type: entryType, value: entryValue, is_inclusion: isInclusion, notes }),
      });
      setEntryValue("");
      setNotes("");
      load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const removeScope = async (scopeId: string) => {
    await apiFetch(`/projects/${projectId}/scope/${scopeId}`, { method: "DELETE" });
    load();
  };

  const confirmAuth = async () => {
    await apiFetch(`/projects/${projectId}`, {
      method: "PATCH",
      body: JSON.stringify({ authorization_confirmed: true, status: "Ready" }),
    });
    load();
  };

  const runScopeTest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!testTarget.trim()) return;
    const res = await apiFetch(`/projects/${projectId}/scope/validate`, {
      method: "POST",
      body: JSON.stringify({ targets: [testTarget.trim()], resolve_dns: false }),
    });
    setTestResult(res.results?.[0] || null);
  };

  if (!project) return <div className="p-8 text-sm text-px-muted">Loading project workspace...</div>;

  return (
    <div className="space-y-6">
      <div className="px-card p-6 flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-2xl font-bold">{project.name}</h1>
            <StatusBadge status={project.status} />
          </div>
          <p className="text-xs text-px-muted mt-1">
            {project.target_organization} • {project.assessment_type} • Auth Ref: {project.authorization_ref || "None"}
          </p>
        </div>
        {!project.authorization_confirmed ? (
          <button onClick={confirmAuth} className="px-btn-primary">
            <ShieldCheck className="w-4 h-4" /> Confirm Authorization &amp; Enable Execution
          </button>
        ) : (
          <div className="flex items-center gap-2 text-xs text-px-success bg-emerald-400/10 border border-emerald-400/30 px-3 py-2 rounded-lg">
            <ShieldCheck className="w-4 h-4" /> Authorization Confirmed
          </div>
        )}
      </div>

      {/* Scope Manager */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 px-card p-5 space-y-4">
          <h2 className="font-semibold">Scope Rules (Exclusions Always Override Inclusions)</h2>
          <form onSubmit={addScope} className="grid grid-cols-1 sm:grid-cols-5 gap-2">
            <select className="px-input" value={isInclusion ? "inc" : "exc"} onChange={(e) => setIsInclusion(e.target.value === "inc")}>
              <option value="inc">INCLUDE</option>
              <option value="exc">EXCLUDE</option>
            </select>
            <select className="px-input" value={entryType} onChange={(e) => setEntryType(e.target.value)}>
              <option value="domain">domain</option>
              <option value="wildcard">wildcard</option>
              <option value="hostname">hostname</option>
              <option value="ip">ip</option>
              <option value="cidr">cidr</option>
              <option value="url_prefix">url_prefix</option>
            </select>
            <input
              className="px-input sm:col-span-2 font-mono text-xs"
              required
              placeholder="*.example.test or admin.example.test"
              value={entryValue}
              onChange={(e) => setEntryValue(e.target.value)}
            />
            <button type="submit" className="px-btn-primary">
              <Plus className="w-4 h-4" /> Add Rule
            </button>
          </form>
          {error && <div className="text-xs text-px-danger">{error}</div>}

          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-px-muted border-b border-px-border">
                <tr>
                  <th className="py-2 pr-3">Policy</th>
                  <th className="py-2 pr-3">Type</th>
                  <th className="py-2 pr-3">Target Value</th>
                  <th className="py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-px-border/60">
                {scopes.map((s) => (
                  <tr key={s.id}>
                    <td className="py-2.5 pr-3">
                      <span className={`font-semibold ${s.is_inclusion ? "text-px-success" : "text-px-danger"}`}>
                        {s.is_inclusion ? "INCLUDE" : "EXCLUDE"}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-px-muted">{s.entry_type}</td>
                    <td className="py-2.5 pr-3 font-mono text-px-text">{s.value}</td>
                    <td className="py-2.5 text-right">
                      <button onClick={() => removeScope(s.id)} className="text-px-muted hover:text-px-danger">
                        <Trash2 className="w-4 h-4 inline" />
                      </button>
                    </td>
                  </tr>
                ))}
                {scopes.length === 0 && (
                  <tr>
                    <td colSpan={4} className="py-6 text-center text-px-muted">
                      No scope rules yet. Add at least one inclusion rule before running tools.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Live Scope Tester */}
        <div className="px-card p-5 space-y-4">
          <h2 className="font-semibold flex items-center gap-2">
            <FlaskConical className="w-4 h-4 text-px-accent" /> Test Scope Engine
          </h2>
          <p className="text-xs text-px-muted">
            Verify how the fail-closed Scope Engine evaluates any domain, URL, IP, or SSRF vector against this project.
          </p>
          <form onSubmit={runScopeTest} className="space-y-3">
            <input
              className="px-input font-mono text-xs"
              placeholder="https://admin.example.test or http://169.254.169.254/"
              value={testTarget}
              onChange={(e) => setTestTarget(e.target.value)}
            />
            <button type="submit" className="w-full px-btn-secondary">
              Validate Target
            </button>
          </form>

          {testResult && (
            <div
              className={`p-4 rounded-lg border text-xs space-y-1.5 ${
                testResult.allowed
                  ? "bg-emerald-400/10 border-emerald-400/40 text-emerald-200"
                  : "bg-red-500/10 border-red-500/40 text-red-200"
              }`}
            >
              <div className="font-bold flex items-center gap-1.5">
                {testResult.allowed ? <CheckCircle2 className="w-4 h-4" /> : <XCircle className="w-4 h-4" />}
                {testResult.allowed ? "ALLOWED (IN-SCOPE)" : "BLOCKED (FAIL-CLOSED)"}
              </div>
              <div className="font-mono text-[11px]">{testResult.reason}</div>
              {testResult.matched_rule && <div className="font-mono text-[11px] opacity-80">Rule: {testResult.matched_rule}</div>}
            </div>
          )}
        </div>
      </div>

      {/* Discovered Assets */}
      <div className="px-card p-5 space-y-3">
        <h2 className="font-semibold">Project Asset Inventory ({assets.length})</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="text-px-muted border-b border-px-border">
              <tr>
                <th className="py-2">Asset</th>
                <th className="py-2">Type</th>
                <th className="py-2">Scope Status</th>
                <th className="py-2">Confidence</th>
                <th className="py-2">Last Seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-px-border/50">
              {assets.map((a) => (
                <tr key={a.id}>
                  <td className="py-2 font-mono text-px-text">{a.canonical_value}</td>
                  <td className="py-2 font-mono text-px-muted">{a.asset_type}</td>
                  <td className="py-2"><StatusBadge status={a.scope_status} /></td>
                  <td className="py-2 capitalize">{a.confidence}</td>
                  <td className="py-2 text-px-muted">{new Date(a.last_seen).toLocaleString()}</td>
                </tr>
              ))}
              {assets.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-px-muted">
                    No assets discovered yet. Run Subfinder, Amass, or Katana from Reconnaissance.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
