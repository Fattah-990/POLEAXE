"use client";
import React, { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Copy, FlaskConical, Layers, Play, ShieldCheck } from "lucide-react";
import { AuthProfileItem, apiFetch, listAuthProfiles, promoteValidationToFinding } from "@/lib/api";
import ToolRunnerPanel from "@/components/ui/ToolRunnerPanel";

const STATE_CHANGING_METHODS = new Set(["POST", "PUT", "PATCH"]);

function verdictBadgeClass(verdict: string): string {
  switch (verdict) {
    case "broken_auth_unauthenticated":
    case "likely_idor_bola":
    case "partial_metadata_leak":
    case "object_existence_oracle":
      return "bg-px-danger/15 text-px-danger border-px-danger/40";
    case "potential_idor_review":
      return "bg-px-warning/15 text-px-warning border-px-warning/40";
    case "properly_protected":
      return "bg-px-success/15 text-px-success border-px-success/40";
    default:
      return "bg-px-elevated text-px-muted border-px-border";
  }
}

export default function ValidationLabPage() {
  const [projects, setProjects] = useState<any[]>([]);
  const [projectId, setProjectId] = useState("");
  const [authProfiles, setAuthProfiles] = useState<AuthProfileItem[]>([]);
  const [labTab, setLabTab] = useState<"single" | "diff">("single");

  // Shared request inputs
  const [method, setMethod] = useState("GET");
  const [url, setUrl] = useState("");
  const [headersJson, setHeadersJson] = useState('{\n  "Accept": "application/json"\n}');
  const [body, setBody] = useState("");
  const [saveEvidence, setSaveEvidence] = useState(true);
  const [runNegativeControl, setRunNegativeControl] = useState(true);
  const [promoteMsg, setPromoteMsg] = useState("");

  // Single replay state
  const [authProfileId, setAuthProfileId] = useState("");
  const [result, setResult] = useState<any>(null);

  // Differential Auth Replay state
  const [primaryAuthId, setPrimaryAuthId] = useState("");
  const [secondaryAuthId, setSecondaryAuthId] = useState("");
  const [includeUnauth, setIncludeUnauth] = useState(true);
  const [confirmStateChanging, setConfirmStateChanging] = useState(false);
  const [diffResult, setDiffResult] = useState<any>(null);

  const [copiedKey, setCopiedKey] = useState("");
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
    setPrimaryAuthId("");
    setSecondaryAuthId("");
    listAuthProfiles(projectId)
      .then((rows) => {
        const active = (rows || []).filter((r) => !r.expired);
        setAuthProfiles(active);
        if (active.length > 0) setPrimaryAuthId(active[0].id);
        if (active.length > 1) setSecondaryAuthId(active[1].id);
      })
      .catch(() => setAuthProfiles([]));
  }, [projectId]);

  const copyText = (key: string, value: string) => {
    if (!value) return;
    navigator.clipboard?.writeText(value).catch(() => {});
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(""), 1800);
  };

  const runReplay = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      const headers = headersJson.trim() ? JSON.parse(headersJson) : {};
      if (labTab === "single") {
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
      } else {
        if (!primaryAuthId) {
          throw new Error("Select a Primary AuthVault Profile (Owner baseline) to run Differential Auth Replay.");
        }
        const res = await apiFetch("/validation/diff-replay", {
          method: "POST",
          body: JSON.stringify({
            project_id: projectId,
            method,
            url,
            primary_auth_profile_id: primaryAuthId,
            ...(secondaryAuthId ? { secondary_auth_profile_id: secondaryAuthId } : {}),
            include_unauthenticated: includeUnauth,
            headers,
            body,
            confirm_state_changing: confirmStateChanging,
        run_negative_control: runNegativeControl,
            save_as_evidence: saveEvidence,
          }),
        });
        setDiffResult(res);
      }
    } catch (err: any) {
      setError(err.message);
      if (labTab === "single") setResult(null);
      else setDiffResult(null);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-bold">Controlled PoC / Validation Lab</h1>
        <p className="text-sm text-px-muted">
          Manual scoped HTTP replay, automated Differential Auth Replay Matrix (IDOR / BOLA / Broken Auth), and strictly bounded active validators.
        </p>
      </div>

      {/* Controlled HTTP Request Replay + Differential Auth Replay Matrix */}
      <div className="px-card p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-px-border pb-4">
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                setLabTab("single");
                setError("");
              }}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 border transition ${
                labTab === "single"
                  ? "bg-px-accent/15 border-px-accent text-px-accent"
                  : "bg-px-bg border-px-border text-px-muted hover:text-px-text"
              }`}
            >
              <FlaskConical className="w-3.5 h-3.5" /> Scoped HTTP Replay
            </button>
            <button
              type="button"
              onClick={() => {
                setLabTab("diff");
                setError("");
              }}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 border transition ${
                labTab === "diff"
                  ? "bg-px-accent/15 border-px-accent text-px-accent"
                  : "bg-px-bg border-px-border text-px-muted hover:text-px-text"
              }`}
            >
              <Layers className="w-3.5 h-3.5" /> Differential Auth Replay (IDOR / BOLA)
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {labTab === "single" && (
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
            )}
            <select className="px-input w-64 pr-8 text-xs truncate" value={projectId} onChange={(e) => setProjectId(e.target.value)}>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
          </div>
        </div>

        <form onSubmit={runReplay} className="space-y-4">
          {labTab === "diff" && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 p-3.5 rounded-lg bg-px-bg border border-px-border">
              <div>
                <label className="block text-[11px] font-medium text-px-muted mb-1">Primary AuthVault (Owner Baseline)</label>
                <select
                  className="px-input pr-8 text-xs"
                  value={primaryAuthId}
                  onChange={(e) => setPrimaryAuthId(e.target.value)}
                >
                  <option value="">Select Primary Profile...</option>
                  {authProfiles.map((ap) => (
                    <option key={ap.id} value={ap.id}>
                      {ap.name} ({ap.header_names.join(", ")})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[11px] font-medium text-px-muted mb-1">Secondary AuthVault (User B / Low-Priv)</label>
                <select
                  className="px-input pr-8 text-xs"
                  value={secondaryAuthId}
                  onChange={(e) => setSecondaryAuthId(e.target.value)}
                >
                  <option value="">None (Compare Unauthenticated Only)</option>
                  {authProfiles.map((ap) => (
                    <option key={ap.id} value={ap.id}>
                      {ap.name} ({ap.header_names.join(", ")})
                    </option>
                  ))}
                </select>
              </div>
              <div className="flex flex-col justify-center gap-2 text-xs">
                <label className="inline-flex items-center gap-2 text-px-text cursor-pointer">
                  <input
                    type="checkbox"
                    checked={includeUnauth}
                    onChange={(e) => setIncludeUnauth(e.target.checked)}
                  />
                  Include Unauthenticated Probe
                </label>
                {STATE_CHANGING_METHODS.has(method) && (
                  <label className="inline-flex items-center gap-2 text-px-warning cursor-pointer font-medium">
                    <input
                      type="checkbox"
                      checked={confirmStateChanging}
                      onChange={(e) => setConfirmStateChanging(e.target.checked)}
                    />
                    Confirm multi-context {method} replay
                  </label>
                )}
              </div>
            </div>
          )}

          <div className="flex flex-col sm:flex-row gap-2">
            <select className="px-input sm:w-32 font-mono" value={method} onChange={(e) => setMethod(e.target.value)}>
              {["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"].map((m) => (
                <option key={m} value={m}>{m}</option>
              ))}
            </select>
            <input
              className="px-input flex-1 font-mono text-xs"
              required
              placeholder={labTab === "diff" ? "https://api.example.test/v1/users/42" : "https://app.example.test/api/v1/health"}
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
            <button type="submit" disabled={loading || !projectId} className="px-btn-primary">
              <Play className="w-4 h-4" />{" "}
              {loading ? "Running..." : labTab === "diff" ? "Run Diff Matrix" : "Replay"}
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs text-px-muted mb-1">Base Request Headers (JSON — secrets auto-redacted)</label>
              <textarea rows={4} className="px-input font-mono text-xs" value={headersJson} onChange={(e) => setHeadersJson(e.target.value)} />
            </div>
            <div>
              <label className="block text-xs text-px-muted mb-1">Request Body (Optional)</label>
              <textarea rows={4} className="px-input font-mono text-xs" value={body} onChange={(e) => setBody(e.target.value)} placeholder='{"test_marker": "poleaxe_non_destructive"}' />
            </div>
          </div>

          <label className="inline-flex items-center gap-2 text-xs text-px-text cursor-pointer">
            <input type="checkbox" checked={saveEvidence} onChange={(e) => setSaveEvidence(e.target.checked)} />
            Automatically store sanitized exchange in Evidence Manager with SHA-256 hash
          </label>
        </form>

        {error && (
          <div className="p-3 rounded-lg bg-px-danger/15 border border-px-danger/40 text-xs text-px-danger flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" /> {error}
          </div>
        )}

        {/* Single Replay Output */}
        {labTab === "single" && result && (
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
            {result.redacted_curl && (
              <div className="p-3 rounded-lg bg-px-bg border border-px-border">
                <div className="flex items-center justify-between mb-1">
                  <span className="text-[11px] text-px-accent uppercase font-semibold">Sanitized cURL PoC</span>
                  <button
                    type="button"
                    onClick={() => copyText("single_curl", result.redacted_curl)}
                    className="text-[11px] font-mono text-px-muted hover:text-px-accent inline-flex items-center gap-1"
                  >
                    {copiedKey === "single_curl" ? <CheckCircle2 className="w-3 h-3 text-px-success" /> : <Copy className="w-3 h-3" />}
                    {copiedKey === "single_curl" ? "Copied" : "Copy cURL"}
                  </button>
                </div>
                <pre className="font-mono text-xs overflow-x-auto whitespace-pre-wrap">{result.redacted_curl}</pre>
              </div>
            )}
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

        {/* Differential Auth Replay Matrix Output */}
        {labTab === "diff" && diffResult && (
          <div className="space-y-4 pt-2">
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span className={`px-2.5 py-1 rounded border font-mono font-semibold uppercase ${verdictBadgeClass(diffResult.overall_verdict)}`}>
                Verdict: {diffResult.overall_verdict} ({diffResult.overall_confidence}%)
              </span>
              {diffResult.saved_evidence && (
                <span className="font-mono text-[11px] text-px-info">
                  Evidence SHA-256: {diffResult.saved_evidence.sha256.slice(0, 16)}...
                </span>
              )}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {(diffResult.comparisons || []).map((cmp: any) => (
                <div key={cmp.context} className="p-4 rounded-lg bg-px-bg border border-px-border space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold uppercase font-mono text-px-text">
                      Primary vs {cmp.context}
                    </span>
                    <span className={`text-[11px] px-2 py-0.5 rounded border font-mono uppercase ${verdictBadgeClass(cmp.verdict)}`}>
                      {cmp.verdict} ({cmp.confidence_score}%)
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-3 text-[11px] font-mono text-px-muted">
                    <span>Baseline: HTTP {cmp.baseline_status}</span>
                    <span>Probe: HTTP {cmp.probe_status}</span>
                    <span>Similarity: {cmp.similarity_pct}%</span>
                  </div>
                  {cmp.sensitive_keys_leaked?.length > 0 && (
                    <div className="text-[11px] font-mono text-px-danger">
                      Leaked Sensitive Keys: {cmp.sensitive_keys_leaked.join(", ")}
                    </div>
                  )}
                  <ul className="list-disc pl-4 text-xs text-px-muted space-y-0.5">
                    {(cmp.signals || []).map((sig: string, idx: number) => (
                      <li key={idx}>{sig}</li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>

            <div className="space-y-3">
              
              {promoteMsg && <div className="text-xs font-mono text-px-accent">{promoteMsg}</div>}
              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <button
                  type="button"
                  className="px-btn-secondary text-xs"
                  onClick={async () => {
                    setPromoteMsg("");
                    try {
                      const created = await promoteValidationToFinding(projectId, {
                        title: `Validation Finding [${diffResult.overall_verdict}] ${url}`,
                        severity: diffResult.overall_verdict === "likely_idor_bola" || diffResult.overall_verdict === "broken_auth_unauthenticated" ? "high" : "medium",
                        confidence: "high",
                        status: "Confirmed",
                        affected_asset: url,
                        endpoint: url,
                        verdict: diffResult.overall_verdict,
                        verification_spec: {
                          mode: "diff_replay",
                          method,
                          url,
                          include_unauthenticated: includeUnauth,
                          confirm_state_changing: confirmStateChanging,
                          run_negative_control: runNegativeControl,
                        },
                      });
                      setPromoteMsg(`Promoted to Finding #${created.id.slice(0, 8)} (context-aware remediation attached).`);
                    } catch (err: any) {
                      setPromoteMsg(err?.message || "Promote failed");
                    }
                  }}
                >
                  Promote to Finding (with Remediation & Re-Verify Spec)
                </button>
              </div>
              {diffResult.comparisons?.map((cmp: any, idx: number) =>
                cmp.structured_diff ? (
                  <div key={idx} className="p-3 rounded-lg bg-px-bg border border-px-border space-y-1">
                    <div className="text-[11px] font-mono text-px-accent">Structured Diff ({cmp.context} — {cmp.structured_diff.mode})</div>
                    <pre className="font-mono text-[11px] text-px-muted overflow-x-auto max-h-36 whitespace-pre-wrap">{JSON.stringify(cmp.structured_diff, null, 2)}</pre>
                  </div>
                ) : null
              )}

              {Object.entries(diffResult.contexts || {}).map(([ctxName, ctxData]: [string, any]) => (
                <div key={ctxName} className="p-3 rounded-lg bg-px-bg border border-px-border space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-mono font-semibold uppercase text-px-accent">
                      Context: {ctxName} — HTTP {ctxData.status_code} ({ctxData.elapsed_ms} ms)
                    </span>
                    {ctxData.redacted_curl && (
                      <button
                        type="button"
                        onClick={() => copyText(`curl_${ctxName}`, ctxData.redacted_curl)}
                        className="text-[11px] font-mono text-px-muted hover:text-px-accent inline-flex items-center gap-1"
                      >
                        {copiedKey === `curl_${ctxName}` ? <CheckCircle2 className="w-3 h-3 text-px-success" /> : <Copy className="w-3 h-3" />}
                        {copiedKey === `curl_${ctxName}` ? "Copied" : "Copy Redacted cURL"}
                      </button>
                    )}
                  </div>
                  <pre className="font-mono text-[11px] text-px-muted overflow-x-auto max-h-40 whitespace-pre-wrap">
                    {ctxData.sanitized_response}
                  </pre>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Controlled SQLmap & Dalfox Validation Adapters */}
      <div className="space-y-3">
        <h2 className="text-lg font-semibold">Bounded Validation Tools (Explicit Approval Required)</h2>
        <ToolRunnerPanel category="validation" />
      </div>
    </div>
  );
}
