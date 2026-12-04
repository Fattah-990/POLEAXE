"use client";
import React, { useEffect, useState } from "react";
import { AlertTriangle, FlaskConical, Play, ShieldCheck } from "lucide-react";
import { AuthProfileItem, apiFetch, listAuthProfiles } from "@/lib/api";
import ToolRunnerPanel from "@/components/ui/ToolRunnerPanel";

export default function ValidationLabPage() {
  const [projects, setProjects] = useState<any[]>([]);
  const [projectId, setProjectId] = useState("");
  const [authProfiles, setAuthProfiles] = useState<AuthProfileItem[]>([]);
  const [authProfileId, setAuthProfileId] = useState("");
  const [method, setMethod] = useState("GET");
  const [url, setUrl] = useState("");
  const [headersJson, setHeadersJson] = useState('{\n  "Accept": "application/json"\n}');
  const [body, setBody] = useState("");
  const [saveEvidence, setSaveEvidence] = useState(true);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    apiFetch("/projects").then((p) => {
      setProjects(p);
      if (p.length > 0) setProjectId(p[0].id);
    });
  }, []);

  useEffect(() => {
    if (!projectId) return;
    setAuthProfileId("");
    listAuthProfiles(projectId)
      .then((rows) => setAuthProfiles((rows || []).filter((r) => !r.expired)))
      .catch(() => setAuthProfiles([]));
  }, [projectId]);

  const runReplay = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      const headers = headersJson.trim() ? JSON.parse(headersJson) : {};
      const res = await apiFetch("/validation/replay", {
        method: "POST",
        body: JSON.stringify({
          project_id: projectId,
          method,
          url,
          headers,
          body,
          save_as_evidence: saveEvidence,
          ...(authProfileId ? { auth_profile_id: authProfileId } : {}),
        }),
      });
      setResult(res);
    } catch (err: any) {
      setError(err.message);
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-bold">Controlled PoC / Validation Lab</h1>
        <p className="text-sm text-px-muted">
          Manual, non-destructive HTTP verification and strictly bounded SQLi detection. Automatic secret redaction and scope checks enforced on every request.
        </p>
      </div>

      {/* Controlled HTTP Request Replay */}
      <div className="px-card p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="font-semibold flex items-center gap-2">
            <FlaskConical className="w-4 h-4 text-px-accent" /> Scoped HTTP Request Replay (Auto-Redacted)
          </h2>
          <div className="flex flex-wrap items-center gap-2">
            <select
              className="px-input w-56 pr-8 text-xs"
              value={authProfileId}
              onChange={(e) => setAuthProfileId(e.target.value)}
              aria-label="AuthVault Profile"
            >
              <option value="">No AuthVault Profile (Anonymous)</option>
              {authProfiles.map((ap) => (
                <option key={ap.id} value={ap.id}>
                  Vault: {ap.name}
                </option>
              ))}
            </select>
            <select className="px-input w-64 pr-8 text-xs truncate" value={projectId} onChange={(e) => setProjectId(e.target.value)}>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
          </div>
        </div>

        <form onSubmit={runReplay} className="space-y-4">
          <div className="flex flex-col sm:flex-row gap-2">
            <select className="px-input sm:w-32 font-mono" value={method} onChange={(e) => setMethod(e.target.value)}>
              {["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"].map((m) => (
                <option key={m} value={m}>{m}</option>
              ))}
            </select>
            <input
              className="px-input flex-1 font-mono text-xs"
              required
              placeholder="https://app.example.test/api/v1/health"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
            <button type="submit" disabled={loading || !projectId} className="px-btn-primary">
              <Play className="w-4 h-4" /> {loading ? "Sending..." : "Replay"}
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs text-px-muted mb-1">Request Headers (JSON — sensitive values auto-redacted)</label>
              <textarea rows={4} className="px-input font-mono text-xs" value={headersJson} onChange={(e) => setHeadersJson(e.target.value)} />
            </div>
            <div>
              <label className="block text-xs text-px-muted mb-1">Request Body (Optional)</label>
              <textarea rows={4} className="px-input font-mono text-xs" value={body} onChange={(e) => setBody(e.target.value)} placeholder='{"test_marker": "poleaxe_non_destructive"}' />
            </div>
          </div>

          <label className="inline-flex items-center gap-2 text-xs text-px-text cursor-pointer">
            <input type="checkbox" checked={saveEvidence} onChange={(e) => setSaveEvidence(e.target.checked)} />
            Automatically store sanitized HTTP exchange in Evidence Manager with SHA-256 hash
          </label>
        </form>

        {error && (
          <div className="p-3 rounded-lg bg-px-danger/15 border border-px-danger/40 text-xs text-px-danger flex items-center gap-2">
            <AlertTriangle className="w-4 h-4" /> {error}
          </div>
        )}

        {result && (
          <div className="space-y-3 pt-2">
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span className="px-2.5 py-1 rounded bg-px-elevated font-mono text-px-accent">HTTP {result.status_code}</span>
              <span className="text-px-muted">{result.elapsed_ms} ms</span>
              <span className="text-px-success flex items-center gap-1">
                <ShieldCheck className="w-3.5 h-3.5" /> Rule: {result.validated_rule}
              </span>
              {result.saved_evidence && (
                <span className="font-mono text-[11px] text-px-info">Evidence SHA-256: {result.saved_evidence.sha256.slice(0, 16)}...</span>
              )}
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="p-3 rounded-lg bg-px-bg border border-px-border">
                <div className="text-[11px] text-px-muted uppercase mb-1">Sanitized Request</div>
                <pre className="font-mono text-xs overflow-x-auto max-h-72 whitespace-pre-wrap">{result.sanitized_request}</pre>
              </div>
              <div className="p-3 rounded-lg bg-px-bg border border-px-border">
                <div className="text-[11px] text-px-muted uppercase mb-1">Sanitized Response</div>
                <pre className="font-mono text-xs overflow-x-auto max-h-72 whitespace-pre-wrap">{result.sanitized_response}</pre>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Controlled SQLmap Validation Adapter */}
      <div className="space-y-3">
        <h2 className="text-lg font-semibold">Bounded Validation Tools (Explicit Approval Required)</h2>
        <ToolRunnerPanel category="validation" />
      </div>
    </div>
  );
}
