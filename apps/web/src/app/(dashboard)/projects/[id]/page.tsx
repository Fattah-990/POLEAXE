"use client";
import React, { useEffect, useMemo, useState } from "react";
import { useParams } from "next/navigation";
import {
  CheckCircle2,
  FileUp,
  FlaskConical,
  KeyRound,
  Plus,
  Search,
  ShieldCheck,
  Trash2,
  XCircle,
} from "lucide-react";
import {
  AuthProfileItem,
  apiFetch,
  createAuthProfile,
  deleteAuthProfile,
  importHackerOneScope,
  listAuthProfiles,
} from "@/lib/api";
import { StatusBadge } from "@/components/ui/Badges";

const ASSET_PAGE_SIZE = 50;

export default function ProjectDetailPage() {
  const params = useParams();
  const projectId = String(params.id);
  const [project, setProject] = useState<any>(null);
  const [scopes, setScopes] = useState<any[]>([]);
  const [assets, setAssets] = useState<any[]>([]);
  const [authProfiles, setAuthProfiles] = useState<AuthProfileItem[]>([]);

  const [entryType, setEntryType] = useState("domain");
  const [entryValue, setEntryValue] = useState("");
  const [isInclusion, setIsInclusion] = useState(true);
  const [notes, setNotes] = useState("");
  const [testTarget, setTestTarget] = useState("");
  const [testResult, setTestResult] = useState<any>(null);
  const [error, setError] = useState("");

  // HackerOne CSV Scope Importer
  const [showH1Import, setShowH1Import] = useState(false);
  const [h1Csv, setH1Csv] = useState("");
  const [h1Result, setH1Result] = useState<any>(null);
  const [h1Busy, setH1Busy] = useState(false);

  // Encrypted AuthVault Profile form
  const [profName, setProfName] = useState("");
  const [profHeaderName, setProfHeaderName] = useState("Cookie");
  const [profHeaderValue, setProfHeaderValue] = useState("");
  const [profTtlHours, setProfTtlHours] = useState(24);
  const [profMsg, setProfMsg] = useState("");

  // Asset inventory filter & pagination
  const [assetSearch, setAssetSearch] = useState("");
  const [assetPage, setAssetPage] = useState(1);

  const load = async () => {
    const [p, s, a, ap] = await Promise.all([
      apiFetch(`/projects/${projectId}`),
      apiFetch(`/projects/${projectId}/scope`),
      apiFetch(`/projects/${projectId}/assets`),
      listAuthProfiles(projectId).catch(() => []),
    ]);
    setProject(p);
    setScopes(s);
    setAssets(a);
    setAuthProfiles(ap);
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

  const handleH1Import = async (apply: boolean) => {
    if (!h1Csv.trim()) return;
    setH1Busy(true);
    setError("");
    try {
      const res = await importHackerOneScope(projectId, {
        program_name: project?.name || "Bug Bounty Program",
        csv_text: h1Csv,
        apply,
      });
      setH1Result(res);
      if (apply) {
        await load();
      }
    } catch (err: any) {
      setError(err.message);
    } finally {
      setH1Busy(false);
    }
  };

  const handleAddAuthProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setProfMsg("");
    setError("");
    try {
      await createAuthProfile(projectId, {
        name: profName.trim(),
        headers: { [profHeaderName.trim()]: profHeaderValue.trim() },
        ttl_hours: profTtlHours,
      });
      setProfName("");
      setProfHeaderValue("");
      setProfMsg("Encrypted auth profile stored in AuthVault.");
      await load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleDeleteAuthProfile = async (profileId: string) => {
    await deleteAuthProfile(projectId, profileId);
    await load();
  };

  const filteredAssets = useMemo(() => {
    const q = assetSearch.trim().toLowerCase();
    if (!q) return assets;
    return assets.filter(
      (a) =>
        (a.canonical_value || "").toLowerCase().includes(q) ||
        (a.asset_type || "").toLowerCase().includes(q) ||
        (a.scope_status || "").toLowerCase().includes(q)
    );
  }, [assets, assetSearch]);

  const totalAssetPages = Math.max(1, Math.ceil(filteredAssets.length / ASSET_PAGE_SIZE));
  const safeAssetPage = Math.min(assetPage, totalAssetPages);
  const visibleAssets = filteredAssets.slice(
    (safeAssetPage - 1) * ASSET_PAGE_SIZE,
    safeAssetPage * ASSET_PAGE_SIZE
  );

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
          <div className="flex items-center gap-2 text-xs text-px-success bg-px-success/10 border border-px-success/35 px-3 py-2 rounded-lg font-medium">
            <ShieldCheck className="w-4 h-4" /> Authorization Confirmed
          </div>
        )}
      </div>

      {/* Scope Manager & Scope Tester */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 px-card p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-semibold">Scope Rules (Exclusions Always Override Inclusions)</h2>
            <button
              type="button"
              onClick={() => setShowH1Import(!showH1Import)}
              className="px-btn-secondary text-xs py-1 px-2.5"
            >
              <FileUp className="w-3.5 h-3.5" /> {showH1Import ? "Hide H1 CSV Importer" : "Import HackerOne CSV"}
            </button>
          </div>

          {showH1Import && (
            <div className="p-4 rounded-xl bg-px-elevated border border-px-border space-y-3 text-xs">
              <div className="font-semibold text-px-text">HackerOne Structured Scope CSV Importer</div>
              <p className="text-px-muted">
                Paste HackerOne scope CSV rows (with <code>identifier,asset_type,eligible_for_bounty,eligible_for_submission</code>) or load a local <code>.csv</code> file.
              </p>
              <input
                type="file"
                accept=".csv,text/csv"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) f.text().then(setH1Csv);
                }}
                className="text-xs text-px-muted file:mr-3 file:py-1 file:px-2.5 file:rounded-md file:border file:border-px-border file:bg-px-bg file:text-xs file:text-px-text"
              />
              <textarea
                rows={4}
                className="px-input font-mono text-xs"
                placeholder="identifier,asset_type,eligible_for_bounty,eligible_for_submission,max_severity,instruction&#10;*.example.com,WILDCARD,true,true,critical,"
                value={h1Csv}
                onChange={(e) => setH1Csv(e.target.value)}
              />
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={h1Busy || !h1Csv.trim()}
                  onClick={() => handleH1Import(false)}
                  className="px-btn-secondary text-xs py-1.5 px-3"
                >
                  Preview Parse
                </button>
                <button
                  type="button"
                  disabled={h1Busy || !h1Csv.trim()}
                  onClick={() => handleH1Import(true)}
                  className="px-btn-primary text-xs py-1.5 px-3"
                >
                  Import &amp; Apply Rules
                </button>
              </div>
              {h1Result && (
                <div className="p-3 rounded-lg bg-px-bg border border-px-border font-mono text-[11px] space-y-1">
                  <div className="text-px-success">
                    Snapshot {h1Result.snapshot_id} — {h1Result.applied ? "Applied" : "Preview"}: +{h1Result.added_count} rules ({h1Result.skipped_count} skipped)
                  </div>
                  {h1Result.warnings?.length > 0 && (
                    <div className="text-px-warning">Warnings: {h1Result.warnings.length} item(s) flagged for review.</div>
                  )}
                </div>
              )}
            </div>
          )}

          <form onSubmit={addScope} className="grid grid-cols-1 sm:grid-cols-5 gap-2">
            <select className="px-input pr-8" value={isInclusion ? "inc" : "exc"} onChange={(e) => setIsInclusion(e.target.value === "inc")}>
              <option value="inc">INCLUDE</option>
              <option value="exc">EXCLUDE</option>
            </select>
            <select className="px-input pr-8" value={entryType} onChange={(e) => setEntryType(e.target.value)}>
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
                  ? "bg-px-success/15 border-px-success/40 text-px-success"
                  : "bg-px-danger/15 border-px-danger/40 text-px-danger"
              }`}
            >
              <div className="font-bold flex items-center gap-1.5">
                {testResult.allowed ? <CheckCircle2 className="w-4 h-4" /> : <XCircle className="w-4 h-4" />}
                {testResult.allowed ? "ALLOWED (IN-SCOPE)" : "BLOCKED (FAIL-CLOSED)"}
              </div>
              <div className="font-mono text-[11px]">{testResult.reason}</div>
              {testResult.matched_rule && <div className="font-mono text-[11px] opacity-85">Rule: {testResult.matched_rule}</div>}
            </div>
          )}
        </div>
      </div>

      {/* Encrypted AuthVault Session Profiles */}
      <div className="px-card p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="font-semibold flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-px-accent" /> Encrypted AuthVault Session Profiles ({authProfiles.length})
            </h2>
            <p className="text-xs text-px-muted mt-0.5">
              Store authenticated target Cookies or Bearer tokens encrypted with AEAD for safe use in Validation Lab without exposing plaintext secrets.
            </p>
          </div>
        </div>

        <form onSubmit={handleAddAuthProfile} className="grid grid-cols-1 md:grid-cols-12 gap-2 items-end">
          <div className="md:col-span-3">
            <label className="block text-[11px] text-px-muted mb-1">Profile Name</label>
            <input
              className="px-input text-xs"
              required
              placeholder="User A Session"
              value={profName}
              onChange={(e) => setProfName(e.target.value)}
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-[11px] text-px-muted mb-1">Header Name</label>
            <input
              className="px-input font-mono text-xs"
              required
              value={profHeaderName}
              onChange={(e) => setProfHeaderName(e.target.value)}
            />
          </div>
          <div className="md:col-span-4">
            <label className="block text-[11px] text-px-muted mb-1">Secret Value (Encrypted at Rest)</label>
            <input
              type="password"
              className="px-input font-mono text-xs"
              required
              placeholder="session=abc... or Bearer eyJ..."
              value={profHeaderValue}
              onChange={(e) => setProfHeaderValue(e.target.value)}
            />
          </div>
          <div className="md:col-span-1">
            <label className="block text-[11px] text-px-muted mb-1">TTL (h)</label>
            <input
              type="number"
              min={1}
              max={720}
              className="px-input font-mono text-xs"
              value={profTtlHours}
              onChange={(e) => setProfTtlHours(Number(e.target.value))}
            />
          </div>
          <div className="md:col-span-2">
            <button type="submit" className="w-full px-btn-primary text-xs py-2">
              <Plus className="w-3.5 h-3.5" /> Save to Vault
            </button>
          </div>
        </form>
        {profMsg && <div className="text-xs text-px-success">{profMsg}</div>}

        {authProfiles.length > 0 && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {authProfiles.map((p) => (
              <div key={p.id} className="p-3 rounded-lg bg-px-elevated border border-px-border flex items-center justify-between gap-2 text-xs">
                <div className="min-w-0">
                  <div className="font-semibold text-px-text truncate">{p.name}</div>
                  <div className="font-mono text-[11px] text-px-muted truncate">
                    Headers: {p.header_names.join(", ")} {p.expired ? "• EXPIRED" : ""}
                  </div>
                </div>
                <button onClick={() => handleDeleteAuthProfile(p.id)} className="text-px-muted hover:text-px-danger shrink-0">
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Discovered Assets (Searchable & Paginated) */}
      <div className="px-card p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="font-semibold">Project Asset Inventory ({filteredAssets.length})</h2>
          <div className="relative w-full sm:w-72">
            <Search className="w-3.5 h-3.5 text-px-muted absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              className="px-input pl-8 text-xs py-1.5"
              placeholder="Filter assets..."
              value={assetSearch}
              onChange={(e) => {
                setAssetSearch(e.target.value);
                setAssetPage(1);
              }}
            />
          </div>
        </div>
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
              {visibleAssets.map((a) => (
                <tr key={a.id}>
                  <td className="py-2 font-mono text-px-text max-w-[420px] truncate">{a.canonical_value}</td>
                  <td className="py-2 font-mono text-px-muted">{a.asset_type}</td>
                  <td className="py-2"><StatusBadge status={a.scope_status} /></td>
                  <td className="py-2 capitalize">{a.confidence}</td>
                  <td className="py-2 text-px-muted">{new Date(a.last_seen).toLocaleString()}</td>
                </tr>
              ))}
              {visibleAssets.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-px-muted">
                    No assets match your filter. Run Reconnaissance tools to populate inventory.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        {filteredAssets.length > ASSET_PAGE_SIZE && (
          <div className="flex items-center justify-between pt-2 border-t border-px-border text-xs text-px-muted">
            <span>
              Page {safeAssetPage} of {totalAssetPages}
            </span>
            <div className="flex gap-2">
              <button
                disabled={safeAssetPage <= 1}
                onClick={() => setAssetPage((p) => Math.max(1, p - 1))}
                className="px-btn-secondary py-1 px-2.5 text-xs"
              >
                Prev
              </button>
              <button
                disabled={safeAssetPage >= totalAssetPages}
                onClick={() => setAssetPage((p) => Math.min(totalAssetPages, p + 1))}
                className="px-btn-secondary py-1 px-2.5 text-xs"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
