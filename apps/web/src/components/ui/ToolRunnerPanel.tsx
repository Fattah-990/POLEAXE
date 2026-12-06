"use client";
import React, { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { AlertTriangle, CheckCircle2, Database, Eye, KeyRound, Play, ShieldAlert, Terminal, Trash2 } from "lucide-react";
import { AuthProfileItem, apiFetch, listAuthProfiles, listProjectAssets } from "@/lib/api";

interface ToolDef {
  tool_key: string;
  name: string;
  category: string;
  binary_name: string;
  binary_available: boolean;
  adapter_version?: string;
  risk_class: string;
  requires_explicit_approval: boolean;
  description: string;
  official_source: string;
  license: string;
  default_preset: string;
  presets: Record<string, any>;
  schema: { fields: Array<any> };
}

const PASSIVE_WILDCARD_TOOLS = new Set(["subfinder", "amass", "gau"]);
const PARAM_VALIDATION_TOOLS = new Set(["sqlmap_limited", "dalfox"]);
const AUTH_VAULT_TOOLS = new Set(["httpx", "katana", "nuclei", "ffuf", "dalfox", "sqlmap_limited"]);
const NUCLEI_APPROVAL_TAGS = new Set(["takeover", "default-login", "rce", "sqli", "ssrf"]);

export default function ToolRunnerPanel({ category }: { category: "reconnaissance" | "scanning" | "validation" }) {
  const router = useRouter();
  const [projects, setProjects] = useState<any[]>([]);
  const [projectId, setProjectId] = useState<string>("");
  const [authProfiles, setAuthProfiles] = useState<AuthProfileItem[]>([]);
  const [authProfileId, setAuthProfileId] = useState<string>("");
  const [tools, setTools] = useState<ToolDef[]>([]);
  const [selectedTool, setSelectedTool] = useState<ToolDef | null>(null);
  const [preset, setPreset] = useState<string>("");
  const [targetsText, setTargetsText] = useState<string>("");
  const [config, setConfig] = useState<Record<string, any>>({});
  const [explicitApproval, setExplicitApproval] = useState<boolean>(false);
  const [approvalJustification, setApprovalJustification] = useState<string>(
    "Authorized non-destructive validation per project Rules of Engagement."
  );
  const [approvalId, setApprovalId] = useState<string>("");
  const [previewCmd, setPreviewCmd] = useState<string>("");
  const [error, setError] = useState<string>("");
  const [feedMsg, setFeedMsg] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);
  const [feeding, setFeeding] = useState<boolean>(false);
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
    setAuthProfileId("");
    listAuthProfiles(projectId)
      .then((rows) => setAuthProfiles((rows || []).filter((r) => !r.expired)))
      .catch(() => setAuthProfiles([]));
    apiFetch(`/projects/${projectId}/scope`)
      .then((s) => {
        setScopes(s);
        const firstInc = s.find((x: any) => x.is_inclusion);
        if (firstInc && !targetsText && selectedTool && !PARAM_VALIDATION_TOOLS.has(selectedTool.tool_key)) {
          const isPassive = PASSIVE_WILDCARD_TOOLS.has(selectedTool.tool_key);
          setTargetsText(isPassive ? firstInc.value : firstInc.value.replace(/^\*\./, ""));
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
    setFeedMsg("");
    setExplicitApproval(false);
    setApprovalId("");
  };

  const needsDynamicApproval = useMemo(() => {
    if (!selectedTool) return false;
    if (selectedTool.requires_explicit_approval) return true;
    if (selectedTool.tool_key === "amass" && config.passive === false) return true;
    if (selectedTool.tool_key === "nuclei") {
      if (Boolean(config.enable_oob)) return true;
      const rawTags = config.tags;
      const tagsList: string[] = Array.isArray(rawTags)
        ? rawTags.map((t) => String(t).trim().toLowerCase())
        : String(rawTags || "")
            .split(",")
            .map((t) => t.trim().toLowerCase())
            .filter(Boolean);
      if (tagsList.some((t) => NUCLEI_APPROVAL_TAGS.has(t))) return true;
    }
    return false;
  }, [selectedTool, config]);

  const getTargetsList = () =>
    targetsText
      .split(/\r?\n|,/)
      .map((s) => s.trim())
      .filter(Boolean);

  const loadAssetsIntoTargets = async (mode: "live" | "params" | "subdomains") => {
    if (!projectId || !selectedTool) return;
    setFeeding(true);
    setError("");
    setFeedMsg("");
    try {
      const isSingleTarget = ["ffuf", "gau", "dalfox", "sqlmap_limited"].includes(selectedTool.tool_key);
      const limit = isSingleTarget ? 1 : mode === "live" ? 250 : 500;
      const rows = await listProjectAssets(projectId, {
        scope_status: "in_scope",
        ...(mode === "live" ? { live_only: true } : {}),
        ...(mode === "params" ? { has_params: true } : {}),
        ...(mode === "subdomains" ? { asset_type: "subdomain" } : {}),
        limit,
      });
      const vals = Array.from(new Set(rows.map((r) => String(r.canonical_value || "").trim()).filter(Boolean)));
      if (vals.length === 0) {
        setFeedMsg(
          mode === "live"
            ? "No live in-scope HTTP URLs found yet. Run HTTPX first."
            : mode === "params"
            ? "No parameterized in-scope URLs found yet. Run Katana or GAU first."
            : "No in-scope subdomains found yet. Run Subfinder or Amass first."
        );
        return;
      }
      setTargetsText(vals.join("\n"));
      setFeedMsg(`Loaded ${vals.length} in-scope ${mode} target(s) from project inventory.`);
      setApprovalId("");
    } catch (e: any) {
      setError(e.message || "Failed to load assets.");
    } finally {
      setFeeding(false);
    }
  };

  const ensureServerApproval = async (): Promise<string | undefined> => {
    if (!selectedTool || !needsDynamicApproval) return undefined;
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

  const supportsAuthVault = Boolean(selectedTool && AUTH_VAULT_TOOLS.has(selectedTool.tool_key));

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
          ...(supportsAuthVault && authProfileId ? { auth_profile_id: authProfileId } : {}),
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
          ...(supportsAuthVault && authProfileId ? { auth_profile_id: authProfileId } : {}),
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

  const targetCount = getTargetsList().length;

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
                  ? "bg-px-elevated border-px-accent ring-1 ring-px-accent/40 shadow-sm"
                  : "bg-px-surface border-px-border hover:border-px-accent/40"
              }`}
            >
              <div className="flex items-center justify-between mb-1.5 gap-2">
                <span className="font-semibold text-px-text">{t.name}</span>
                <span
                  className={`text-[11px] px-2 py-0.5 rounded border font-mono font-semibold uppercase shrink-0 ${
                    t.risk_class === "high"
                      ? "bg-px-danger/15 text-px-danger border-px-danger/35"
                      : t.risk_class === "medium"
                      ? "bg-px-warning/15 text-px-warning border-px-warning/35"
                      : "bg-px-success/15 text-px-success border-px-success/35"
                  }`}
                >
                  Risk: {t.risk_class}
                </span>
              </div>
              <p className="text-xs text-px-muted line-clamp-2">{t.description}</p>
              <div className="mt-3 flex items-center justify-between text-[11px] font-mono text-px-muted">
                <span>bin: {t.binary_name}</span>
                <span className={t.binary_available ? "text-px-success font-medium" : "text-px-warning font-medium"}>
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
                License: {selectedTool.license} • Adapter v{selectedTool.adapter_version || "1.0.7"} • Executed via argument array (
                <code className="font-mono text-px-accent">shell=False</code>)
              </p>
            </div>
            <div className="w-full sm:w-80">
              <label className="block text-xs text-px-muted mb-1">Active Project (Scope Context)</label>
              <select
                className="px-input pr-8 truncate text-xs"
                value={projectId}
                onChange={(e) => setProjectId(e.target.value)}
              >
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
                <div className="flex items-center justify-between mb-1">
                  <label className="text-xs font-medium text-px-muted">
                    Authorized Targets (one per line){targetCount > 0 ? ` — ${targetCount} loaded` : ""}
                  </label>
                  {targetsText && (
                    <button
                      type="button"
                      onClick={() => {
                        setTargetsText("");
                        setFeedMsg("");
                      }}
                      className="text-[11px] text-px-muted hover:text-px-danger inline-flex items-center gap-1"
                    >
                      <Trash2 className="w-3 h-3" /> Clear
                    </button>
                  )}
                </div>
                <textarea
                  rows={5}
                  className="px-input font-mono text-xs"
                  placeholder={
                    PARAM_VALIDATION_TOOLS.has(selectedTool.tool_key)
                      ? "https://app.example.test/search?q=1"
                      : "example.test\nhttps://app.example.test"
                  }
                  value={targetsText}
                  onChange={(e) => {
                    setTargetsText(e.target.value);
                    setApprovalId("");
                  }}
                />

                {/* Smart Pipeline Asset Feeder */}
                <div className="mt-2 flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    disabled={feeding || !projectId}
                    onClick={() => loadAssetsIntoTargets("live")}
                    className="text-[11px] font-mono px-2.5 py-1 rounded bg-px-accent/10 border border-px-accent/30 text-px-accent hover:bg-px-accent hover:text-white transition inline-flex items-center gap-1"
                  >
                    <Database className="w-3 h-3" /> Load Live URLs (HTTPX)
                  </button>
                  <button
                    type="button"
                    disabled={feeding || !projectId}
                    onClick={() => loadAssetsIntoTargets("params")}
                    className="text-[11px] font-mono px-2.5 py-1 rounded bg-px-info/10 border border-px-info/30 text-px-info hover:bg-px-info hover:text-white transition inline-flex items-center gap-1"
                  >
                    <Database className="w-3 h-3" /> Load Parameterized URLs
                  </button>
                  {!PARAM_VALIDATION_TOOLS.has(selectedTool.tool_key) && (
                    <button
                      type="button"
                      disabled={feeding || !projectId}
                      onClick={() => loadAssetsIntoTargets("subdomains")}
                      className="text-[11px] font-mono px-2.5 py-1 rounded bg-px-elevated border border-px-border text-px-text hover:border-px-accent transition inline-flex items-center gap-1"
                    >
                      <Database className="w-3 h-3" /> Load Subdomains
                    </button>
                  )}
                </div>

                {feedMsg && <div className="mt-1.5 text-[11px] font-mono text-px-success">{feedMsg}</div>}

                {/* Quick Scope Chips (only for non-parameter-validation tools) */}
                {scopes.length > 0 && !PARAM_VALIDATION_TOOLS.has(selectedTool.tool_key) && (
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {scopes
                      .filter((s) => s.is_inclusion)
                      .slice(0, 6)
                      .map((s) => (
                        <button
                          key={s.id}
                          type="button"
                          onClick={() => {
                            const isPassive = PASSIVE_WILDCARD_TOOLS.has(selectedTool.tool_key);
                            const val = isPassive ? s.value : s.value.replace(/^\*\./, "");
                            setTargetsText((prev) => {
                              const lines = prev
                                .split(/\r?\n/)
                                .map((l) => l.trim())
                                .filter(Boolean);
                              if (lines.includes(val)) return prev;
                              return lines.length > 0 ? `${lines.join("\n")}\n${val}` : val;
                            });
                          }}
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
                  className="px-input pr-8"
                  value={preset}
                  onChange={(e) => {
                    const pKey = e.target.value;
                    setPreset(pKey);
                    setApprovalId("");
                    const pObj = selectedTool.presets[pKey];
                    if (pObj) {
                      const { label: _l, impact: _i, ...presetParams } = pObj;
                      setConfig((prev) => ({ ...prev, ...presetParams }));
                    }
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

              {supportsAuthVault && (
                <div>
                  <label className="block text-xs font-medium text-px-muted mb-1 flex items-center gap-1.5">
                    <KeyRound className="w-3.5 h-3.5 text-px-accent" /> AuthVault Authenticated Session (Optional)
                  </label>
                  <select
                    className="px-input pr-8 text-xs"
                    value={authProfileId}
                    onChange={(e) => setAuthProfileId(e.target.value)}
                  >
                    <option value="">No AuthVault Profile (Unauthenticated / Custom Headers Only)</option>
                    {authProfiles.map((ap) => (
                      <option key={ap.id} value={ap.id}>
                        Vault: {ap.name} ({ap.header_names.join(", ")})
                      </option>
                    ))}
                  </select>
                  <p className="text-[11px] text-px-muted mt-1">
                    Credentials are decrypted only in worker memory at runtime and automatically redacted from logs &amp; evidence.
                  </p>
                </div>
              )}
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
                        onChange={(e) => {
                          setConfig({ ...config, [field.name]: e.target.checked });
                          setApprovalId("");
                        }}
                        className="rounded border-px-border bg-px-bg text-px-accent"
                      />
                      Enabled
                    </label>
                  ) : field.type === "select" ? (
                    <select
                      className="px-input pr-8"
                      value={String(config[field.name] ?? field.default)}
                      onChange={(e) => {
                        setConfig({ ...config, [field.name]: e.target.value });
                        setApprovalId("");
                      }}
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
                              setApprovalId("");
                            }}
                            className={`px-2.5 py-1 rounded-md text-xs font-mono uppercase border ${
                              checked
                                ? "bg-px-accent/20 border-px-accent text-px-accent font-semibold"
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
                      onChange={(e) => {
                        setConfig({ ...config, [field.name]: e.target.value });
                        setApprovalId("");
                      }}
                    />
                  ) : (
                    <input
                      type={field.type === "number" ? "number" : "text"}
                      min={field.min}
                      max={field.max}
                      className="px-input font-mono text-xs"
                      value={config[field.name] ?? ""}
                      onChange={(e) => {
                        setConfig({
                          ...config,
                          [field.name]: field.type === "number" ? Number(e.target.value) : e.target.value,
                        });
                        setApprovalId("");
                      }}
                    />
                  )}
                </div>
              ))}
            </div>
          </div>

          {needsDynamicApproval && (
            <div className="p-4 rounded-lg bg-px-danger/10 border border-px-danger/40 flex items-start gap-3">
              <ShieldAlert className="w-5 h-5 text-px-danger shrink-0 mt-0.5" />
              <div className="space-y-2 text-xs flex-1">
                <div className="font-semibold text-px-danger">Explicit Operator Approval Required</div>
                <p className="text-px-text/90">
                  This configuration enables active high-impact probing (e.g. validation exploits, Amass active mode,
                  Nuclei high-value tags like takeover/rce/sqli/ssrf, or OOB/Interactsh callbacks). Confirm that target
                  authorization and Rules of Engagement explicitly permit this test.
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
