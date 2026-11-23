"use client";
import React, { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { AlertTriangle, CheckCircle2, Eye, Play, ShieldAlert, Terminal } from "lucide-react";
import { apiFetch } from "@/lib/api";

interface ToolDef {
  tool_key: string;
  name: string;
  category: string;
  binary_name: string;
  binary_available: boolean;
  risk_class: string;
  requires_explicit_approval: boolean;
  description: string;
  official_source: string;
  license: string;
  default_preset: string;
  presets: Record<string, any>;
  schema: { fields: Array<any> };
}

export default function ToolRunnerPanel({ category }: { category: "reconnaissance" | "scanning" | "validation" }) {
  const router = useRouter();
  const [projects, setProjects] = useState<any[]>([]);
  const [projectId, setProjectId] = useState<string>("");
  const [tools, setTools] = useState<ToolDef[]>([]);
  const [selectedTool, setSelectedTool] = useState<ToolDef | null>(null);
  const [preset, setPreset] = useState<string>("");
  const [targetsText, setTargetsText] = useState<string>("");
  const [config, setConfig] = useState<Record<string, any>>({});
  const [explicitApproval, setExplicitApproval] = useState<boolean>(false);
  const [approvalJustification, setApprovalJustification] = useState<string>("Authorized non-destructive validation per project Rules of Engagement.");
  const [approvalId, setApprovalId] = useState<string>("");
  const [previewCmd, setPreviewCmd] = useState<string>("");
  const [error, setError] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);
  const [scopes, setScopes] = useState<any[]>([]);

  useEffect(() => {
    Promise.all([apiFetch("/projects"), apiFetch("/tools")]).then(([projs, allTools]) => {
      setProjects(projs);
      if (projs.length > 0) setProjectId(projs[0].id);
      const filtered = allTools.filter((t: ToolDef) => t.category === category);
      setTools(filtered);
      if (filtered.length > 0) selectTool(filtered[0]);
    });
  }, [category]);

  useEffect(() => {
    if (!projectId) return;
    apiFetch(`/projects/${projectId}/scope`)
      .then((s) => {
        setScopes(s);
        const firstInc = s.find((x: any) => x.is_inclusion);
        if (firstInc && !targetsText) {
          setTargetsText(firstInc.value.replace(/^\*\./, ""));
        }
      })
      .catch(() => {});
  }, [projectId]);

  const selectTool = (tool: ToolDef) => {
    setSelectedTool(tool);
    setPreset(tool.default_preset);
    const defaults: Record<string, any> = {};
    for (const f of tool.schema.fields || []) {
      defaults[f.name] = f.default;
    }
    setConfig(defaults);
    setPreviewCmd("");
    setError("");
    setExplicitApproval(false);
    setApprovalId("");
  };

  const getTargetsList = () =>
    targetsText
      .split(/\r?\n|,/)
      .map((s) => s.trim())
      .filter(Boolean);

  const ensureServerApproval = async (): Promise<string | undefined> => {
    if (!selectedTool) return undefined;
    const needsApproval =
      selectedTool.requires_explicit_approval ||
      (selectedTool.tool_key === "amass" && config.passive === false);
    if (!needsApproval) return undefined;
    if (!explicitApproval) {
      throw new Error("Check the operator authorization box before requesting server-side approval.");
    }
    if (approvalId) return approvalId;
    const appRes = await apiFetch<{ approval_id: string }>(`/projects/${projectId}/approvals`, {
      method: "POST",
      body: JSON.stringify({
        tool_key: selectedTool.tool_key,
        targets: getTargetsList(),
        justification: approvalJustification.trim() || "Authorized validation within project scope.",
      }),
    });
    setApprovalId(appRes.approval_id);
    return appRes.approval_id;
  };

  const handlePreview = async () => {
    if (!selectedTool || !projectId) return;
    setError("");
    setLoading(true);
    try {
      const srvApprovalId = await ensureServerApproval();
      const res = await apiFetch(`/projects/${projectId}/jobs/preview`, {
        method: "POST",
        body: JSON.stringify({
          tool_key: selectedTool.tool_key,
          targets: getTargetsList(),
          preset,
          config,
          explicit_approval: explicitApproval,
          approval_id: srvApprovalId,
        }),
      });
      setPreviewCmd(res.command_preview);
    } catch (e: any) {
      setError(e.message);
      setPreviewCmd("");
    } finally {
      setLoading(false);
    }
  };

  const handleRun = async () => {
    if (!selectedTool || !projectId) return;
    setError("");
    setLoading(true);
    try {
      const srvApprovalId = await ensureServerApproval();
      const job = await apiFetch(`/projects/${projectId}/jobs`, {
        method: "POST",
        body: JSON.stringify({
          tool_key: selectedTool.tool_key,
          targets: getTargetsList(),
          preset,
          config,
          explicit_approval: explicitApproval,
          approval_id: srvApprovalId,
        }),
      });
      setApprovalId("");
      router.push(`/monitor?job=${job.id}`);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Tool Selector Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {tools.map((t) => {
          const active = selectedTool?.tool_key === t.tool_key;
          return (
            <button
              key={t.tool_key}
              onClick={() => selectTool(t)}
              className={`text-left p-4 rounded-xl border transition ${
                active
                  ? "bg-px-elevated border-px-accent shadow-lg shadow-sky-500/5"
                  : "bg-px-surface border-px-border hover:border-px-accent/40"
              }`}
            >
              <div className="flex items-center justify-between mb-1.5">
                <span className="font-semibold text-px-text">{t.name}</span>
                <span
                  className={`text-[11px] px-2 py-0.5 rounded font-mono uppercase ${
                    t.risk_class === "high"
                      ? "bg-red-500/15 text-red-400"
                      : t.risk_class === "medium"
                      ? "bg-amber-400/15 text-amber-300"
                      : "bg-emerald-400/15 text-emerald-300"
                  }`}
                >
                  Risk: {t.risk_class}
                </span>
              </div>
              <p className="text-xs text-px-muted line-clamp-2">{t.description}</p>
              <div className="mt-3 flex items-center justify-between text-[11px] font-mono text-px-muted">
                <span>bin: {t.binary_name}</span>
                <span className={t.binary_available ? "text-px-success" : "text-px-warning"}>
                  {t.binary_available ? "Worker Ready" : "Worker Container"}
                </span>
              </div>
            </button>
          );
        })}
      </div>

      {/* Schema-Driven Configuration Form */}
      {selectedTool && (
        <div className="px-card p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-px-border pb-4">
            <div>
              <h2 className="text-lg font-semibold text-px-text">{selectedTool.name} Configuration</h2>
              <p className="text-xs text-px-muted mt-0.5">
                License: {selectedTool.license} • Adapter v1.0.0 • Executed via argument array (<code className="font-mono text-px-accent">shell=False</code>)
              </p>
            </div>
            <div className="w-full sm:w-72">
              <label className="block text-xs text-px-muted mb-1">Active Project (Scope Context)</label>
              <select className="px-input" value={projectId} onChange={(e) => setProjectId(e.target.value)}>
                {projects.length === 0 && <option value="">No projects — create one first</option>}
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.status})
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-px-muted mb-1">Authorized Targets (one per line)</label>
                <textarea
                  rows={4}
                  className="px-input font-mono text-xs"
                  placeholder="example.test&#10;https://app.example.test"
                  value={targetsText}
                  onChange={(e) => setTargetsText(e.target.value)}
                />
                {scopes.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {scopes
                      .filter((s) => s.is_inclusion)
                      .slice(0, 6)
                      .map((s) => (
                        <button
                          key={s.id}
                          type="button"
                          onClick={() => setTargetsText(s.value.replace(/^\*\./, ""))}
                          className="text-[11px] font-mono px-2 py-0.5 rounded bg-px-elevated border border-px-border text-px-accent hover:border-px-accent"
                        >
                          + {s.value}
                        </button>
                      ))}
                  </div>
                )}
              </div>

              <div>
                <label className="block text-xs font-medium text-px-muted mb-1">Safety Preset</label>
                <select
                  className="px-input"
                  value={preset}
                  onChange={(e) => {
                    const pKey = e.target.value;
                    setPreset(pKey);
                    const pObj = selectedTool.presets[pKey];
                    if (pObj) setConfig((prev) => ({ ...prev, ...pObj }));
                  }}
                >
                  {Object.entries(selectedTool.presets).map(([k, v]: [string, any]) => (
                    <option key={k} value={k}>
                      {v.label || k}
                    </option>
                  ))}
                </select>
                {selectedTool.presets[preset]?.impact && (
                  <p className="text-xs text-px-muted mt-1.5 flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5 text-px-success shrink-0" />
                    {selectedTool.presets[preset].impact}
                  </p>
                )}
              </div>
            </div>

            <div className="space-y-3">
              {(selectedTool.schema.fields || []).map((field: any) => (
                <div key={field.name}>
                  <label className="block text-xs font-medium text-px-muted mb-1">{field.label}</label>
                  {field.type === "boolean" ? (
                    <label className="inline-flex items-center gap-2 text-sm text-px-text cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(config[field.name])}
                        onChange={(e) => setConfig({ ...config, [field.name]: e.target.checked })}
                        className="rounded border-px-border bg-px-bg text-px-accent"
                      />
                      Enabled
                    </label>
                  ) : field.type === "select" ? (
                    <select
                      className="px-input"
                      value={config[field.name] ?? field.default}
                      onChange={(e) => setConfig({ ...config, [field.name]: e.target.value })}
                    >
                      {field.options.map((opt: string) => (
                        <option key={opt} value={opt}>
                          {opt}
                        </option>
                      ))}
                    </select>
                  ) : field.type === "multiselect" ? (
                    <div className="flex flex-wrap gap-2">
                      {field.options.map((opt: string) => {
                        const arr: string[] = Array.isArray(config[field.name]) ? config[field.name] : field.default || [];
                        const checked = arr.includes(opt);
                        return (
                          <button
                            key={opt}
                            type="button"
                            onClick={() => {
                              const next = checked ? arr.filter((x) => x !== opt) : [...arr, opt];
                              setConfig({ ...config, [field.name]: next });
                            }}
                            className={`px-2.5 py-1 rounded-md text-xs font-mono uppercase border ${
                              checked
                                ? "bg-px-accent/20 border-px-accent text-px-accent"
                                : "bg-px-bg border-px-border text-px-muted"
                            }`}
                          >
                            {opt}
                          </button>
                        );
                      })}
                    </div>
                  ) : field.type === "tags" ? (
                    <input
                      type="text"
                      className="px-input font-mono text-xs"
                      value={Array.isArray(config[field.name]) ? config[field.name].join(",") : config[field.name] || ""}
                      onChange={(e) => setConfig({ ...config, [field.name]: e.target.value })}
                    />
                  ) : (
                    <input
                      type={field.type === "number" ? "number" : "text"}
                      min={field.min}
                      max={field.max}
                      className="px-input font-mono text-xs"
                      value={config[field.name] ?? ""}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          [field.name]: field.type === "number" ? Number(e.target.value) : e.target.value,
                        })
                      }
                    />
                  )}
                </div>
              ))}
            </div>
          </div>

          {selectedTool.requires_explicit_approval && (
            <div className="p-4 rounded-lg bg-px-danger/10 border border-px-danger/40 flex items-start gap-3">
              <ShieldAlert className="w-5 h-5 text-px-danger shrink-0 mt-0.5" />
              <div className="space-y-2 text-xs">
                <div className="font-semibold text-px-danger">Explicit Operator Approval Required</div>
                <p className="text-px-text/90">
                  This validation profile performs active non-destructive probing. Confirm that target ownership,
                  scope boundaries, and Rules of Engagement explicitly permit this test.
                </p>
                <div className="space-y-2">
                  <input
                    type="text"
                    className="px-input text-xs"
                    value={approvalJustification}
                    onChange={(e) => {
                      setApprovalJustification(e.target.value);
                      setApprovalId("");
                    }}
                    placeholder="Justification / RoE reference for server-side approval record"
                  />
                  <label className="inline-flex items-center gap-2 font-medium text-px-text cursor-pointer">
                    <input
                      type="checkbox"
                      checked={explicitApproval}
                      onChange={(e) => {
                        setExplicitApproval(e.target.checked);
                        setApprovalId("");
                      }}
                    />
                    I confirm explicit authorization and request a server-side approval record (15m TTL).
                  </label>
                </div>
              </div>
            </div>
          )}

          {error && (
            <div className="p-3 rounded-lg bg-px-danger/15 border border-px-danger/40 text-xs text-px-danger flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {previewCmd && (
            <div className="p-4 rounded-lg bg-px-bg border border-px-border space-y-1.5">
              <div className="text-[11px] uppercase tracking-wider text-px-accent font-semibold flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5" /> Backend Validated Command Preview (Read-Only)
              </div>
              <pre className="font-mono text-xs text-px-text overflow-x-auto whitespace-pre-wrap">{previewCmd}</pre>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-3 pt-2">
            <button onClick={handlePreview} disabled={loading || !projectId} className="px-btn-secondary">
              <Eye className="w-4 h-4" /> Preview Command &amp; Validate Scope
            </button>
            <button onClick={handleRun} disabled={loading || !projectId} className="px-btn-primary">
              <Play className="w-4 h-4" /> Execute Job on Worker
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
