const API_BASE = process.env.NEXT_PUBLIC_API_URL || "/api/v1";

export async function apiFetch<T = any>(path: string, options: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    ...(options.headers as Record<string, string>),
  };

  if (!(options.body instanceof FormData) && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
    credentials: "include",
  });

  if (res.status === 401 && typeof window !== "undefined" && !window.location.pathname.startsWith("/login")) {
    window.location.href = "/login";
    throw new Error("Session expired");
  }

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const err = await res.json();
      detail = err.detail || detail;
    } catch {
      /* ignore */
    }
    throw new Error(detail);
  }

  const contentType = res.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    return res.json();
  }
  return (await res.text()) as unknown as T;
}

export function getApiBase(): string {
  return API_BASE;
}

export interface HuntCandidate {
  id: string;
  project_id: string;
  title: string;
  capability?: string;
  suggested_tool?: string | null;
  severity: string;
  risk_class: string;
  perspective?: string;
  scope_status: string;
  approval_status: string;
  requires_approval: boolean;
  target?: string;
  confidence?: string;
  summary?: string;
}

export interface IntelligenceCluster {
  id: string;
  project_id: string;
  title: string;
  risk_score: number;
  severity: string;
  verified: boolean;
  sources: string[];
  summary?: string;
}

export interface CoverageCell {
  host: string;
  endpoint?: string;
  risk_class: string;
  coverage_pct: number;
  tested_count: number;
  total_count: number;
  gaps?: string[];
}

export interface CoverageMatrixResponse {
  project_id: string;
  overall_coverage_pct?: number;
  cells: CoverageCell[];
}

export interface AuthProfileItem {
  id: string;
  project_id: string;
  name: string;
  header_names: string[];
  expired?: boolean;
  expires_at?: string | null;
  created_at: string;
}

export async function runHunt(projectId: string, payload: Record<string, any> = {}): Promise<any> {
  return apiFetch(`/projects/${projectId}/hunt/run`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function listHuntCandidates(
  projectId: string,
  params: { severity?: string; risk_class?: string; scope_status?: string } = {}
): Promise<HuntCandidate[]> {
  const qs = new URLSearchParams();
  if (params.severity && params.severity !== "all") qs.set("severity", params.severity);
  if (params.risk_class && params.risk_class !== "all") qs.set("risk_class", params.risk_class);
  if (params.scope_status && params.scope_status !== "all") qs.set("scope_status", params.scope_status);
  const query = qs.toString() ? `?${qs.toString()}` : "";
  const data = await apiFetch<any>(`/projects/${projectId}/hunt/candidates${query}`);
  return Array.isArray(data) ? data : data?.items || data?.candidates || [];
}

export async function decideHuntApproval(
  projectId: string,
  candidateId: string,
  decision: "approve" | "reject",
  notes?: string,
  autoExecute: boolean = false
): Promise<any> {
  return apiFetch(`/projects/${projectId}/hunt/candidates/${candidateId}/approval`, {
    method: "POST",
    body: JSON.stringify({
      decision,
      ...(notes ? { notes } : {}),
      auto_execute: autoExecute,
    }),
  });
}

export async function bulkDecideHuntApprovals(
  projectId: string,
  candidateIds: string[],
  decision: "approve" | "reject",
  autoExecute: boolean = false,
  notes?: string
): Promise<any> {
  return apiFetch(`/projects/${projectId}/hunt/candidates/bulk`, {
    method: "POST",
    body: JSON.stringify({
      candidate_ids: candidateIds,
      decision,
      auto_execute: autoExecute,
      ...(notes ? { notes } : {}),
    }),
  });
}

export async function correlateIntelligence(projectId: string, payload: Record<string, any> = {}): Promise<any> {
  return apiFetch(`/projects/${projectId}/intelligence/correlate`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function listIntelligenceClusters(projectId: string): Promise<IntelligenceCluster[]> {
  const data = await apiFetch<any>(`/projects/${projectId}/intelligence/clusters`);
  return Array.isArray(data) ? data : data?.items || data?.clusters || [];
}

export async function getCoverageMatrix(projectId: string): Promise<CoverageMatrixResponse> {
  const data = await apiFetch<any>(`/projects/${projectId}/coverage/matrix`);
  return {
    project_id: projectId,
    overall_coverage_pct: data?.overall_coverage_pct,
    cells: Array.isArray(data?.cells) ? data.cells : Array.isArray(data?.items) ? data.items : [],
  };
}

export async function listProjectAssets(
  projectId: string,
  params: { scope_status?: string; asset_type?: string; live_only?: boolean; has_params?: boolean; limit?: number } = {}
): Promise<any[]> {
  const qs = new URLSearchParams();
  if (params.scope_status) qs.set("scope_status", params.scope_status);
  if (params.asset_type) qs.set("asset_type", params.asset_type);
  if (params.live_only) qs.set("live_only", "true");
  if (params.has_params) qs.set("has_params", "true");
  if (params.limit) qs.set("limit", String(params.limit));
  const query = qs.toString() ? `?${qs.toString()}` : "";
  return apiFetch<any[]>(`/projects/${projectId}/assets${query}`);
}

export async function importHackerOneScope(
  projectId: string,
  payload: { program_name: string; csv_text: string; proxy_json_text?: string; apply: boolean }
): Promise<any> {
  return apiFetch(`/projects/${projectId}/scope/import/hackerone`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function listAuthProfiles(projectId: string): Promise<AuthProfileItem[]> {
  return apiFetch<AuthProfileItem[]>(`/projects/${projectId}/auth-profiles`);
}

export async function createAuthProfile(
  projectId: string,
  payload: { name: string; headers: Record<string, string>; ttl_hours?: number }
): Promise<AuthProfileItem> {
  return apiFetch<AuthProfileItem>(`/projects/${projectId}/auth-profiles`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function deleteAuthProfile(projectId: string, profileId: string): Promise<any> {
  return apiFetch(`/projects/${projectId}/auth-profiles/${profileId}`, { method: "DELETE" });
}

export async function previewEvidence(evidenceId: string): Promise<any> {
  return apiFetch(`/evidence/${evidenceId}/preview`);
}

export async function deleteEvidence(evidenceId: string): Promise<any> {
  return apiFetch(`/evidence/${evidenceId}`, { method: "DELETE" });
}

export async function changePassword(currentPassword: string, newPassword: string): Promise<any> {
  return apiFetch("/auth/change-password", {
    method: "POST",
    body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
  });
}


// ==================== v1.0.7 R3-R6 UPGRADE HELPERS ====================
export interface ReconProviderStatus {
  configured: boolean;
  providers: string[];
  key_counts: Record<string, number>;
  updated_at: string | null;
}

export interface TacticalPlanItem {
  id: string;
  lane: string;
  title: string;
  host: string;
  target_url: string;
  evidence_confidence: number;
  honest_severity: string;
  leverage: string;
  tier?: string;
  predicate_matched?: string;
  trust_boundary?: string;
  evidence_facts: string[];
  recommended_action: {
    kind: string;
    label: string;
    tool_key?: string;
    preset?: string;
    targets?: string[];
    config?: Record<string, any>;
    url?: string;
    method?: string;
  };
}

export interface TacticalPlanResponse {
  project_id: string;
  methodology: string;
  counts: {
    verified_low_medium_wins: number;
    targeted_validation_probes: number;
    verified_chain_candidates: number;
  };
  lanes: {
    verified_low_medium_wins: TacticalPlanItem[];
    targeted_validation_probes: TacticalPlanItem[];
    verified_chain_candidates: TacticalPlanItem[];
  };
}

export async function getReconProviders(): Promise<ReconProviderStatus> {
  return apiFetch<ReconProviderStatus>("/settings/recon-providers");
}

export async function upsertReconProviders(providers: Record<string, string[]>): Promise<ReconProviderStatus> {
  return apiFetch<ReconProviderStatus>("/settings/recon-providers", {
    method: "PUT",
    body: JSON.stringify({ providers }),
  });
}

export async function deleteReconProviders(): Promise<{ deleted: boolean }> {
  return apiFetch("/settings/recon-providers", { method: "DELETE" });
}

export async function createBatchJobs(
  projectId: string,
  payload: {
    tool_key: string;
    targets: string[];
    preset?: string;
    config?: Record<string, any>;
    approval_id?: string;
    auth_profile_id?: string;
  }
): Promise<{ batch_id: string; tool_key: string; count: number; jobs: any[] }> {
  return apiFetch(`/projects/${projectId}/jobs/batch`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function getJobTelemetry(jobId: string): Promise<{
  job_id: string;
  status: string;
  tool_key: string;
  l4_egress: Record<string, any>;
  l7_http: Record<string, any>;
}> {
  return apiFetch(`/jobs/${jobId}/telemetry`);
}

export async function getTacticalPlan(projectId: string): Promise<TacticalPlanResponse> {
  return apiFetch<TacticalPlanResponse>(`/projects/${projectId}/hunt/tactical-plan`);
}

export async function promoteValidationToFinding(
  projectId: string,
  payload: Record<string, any>
): Promise<any> {
  return apiFetch(`/projects/${projectId}/findings/promote`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function reverifyFindingFix(
  findingId: string,
  payload: { primary_auth_profile_id?: string; secondary_auth_profile_id?: string; save_evidence?: boolean } = {}
): Promise<any> {
  return apiFetch(`/findings/${findingId}/reverify`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}
