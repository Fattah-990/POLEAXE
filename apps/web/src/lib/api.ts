const API_BASE = process.env.NEXT_PUBLIC_API_URL || "/api/v1";

export async function apiFetch<T = any>(path: string, options: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    ...(options.headers as Record<string, string>),
  };

  if (!(options.body instanceof FormData) && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }

  // Session authentication relies strictly on HttpOnly cookies (credentials: "include")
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
  severity: string;
  risk_class: string;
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
