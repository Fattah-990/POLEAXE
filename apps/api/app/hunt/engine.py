from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

from ..databus.bus import UniversalDataBus
from ..plugins.registry import PluginRegistry
from ..policy.engine import PolicyEngine, ProjectSecurityPolicy
from ..scope.importer import ScopeSnapshot
from packages.scope_engine.engine import ScopeBlockedError


SENSITIVE_PARAM_HINTS = {
    "user_id",
    "uid",
    "id",
    "tab",
    "url",
    "redirect",
    "next",
    "return_url",
    "callback",
    "token",
    "file",
    "path",
}

ACCESS_CONTROL_PARAM_HINTS = {"user_id", "uid", "id", "account_id", "org_id", "profile_id"}
REDIRECT_SSRF_PARAM_HINTS = {"url", "redirect", "next", "return_url", "callback", "dest", "target"}
CRITICAL_AUTH_PARAM_HINTS = {"token", "role", "admin", "file", "path", "secret"}

SENSITIVE_PATH_HINTS = ("/api/", "/admin", "/auth", "/oauth", "/export", "/profile", "/debug")
MISCONFIG_PATH_HINTS = ("/debug", "/metrics", "/swagger", "/openapi", "/graphql", "/.well-known", "/status", "/backup")
BENIGN_WELL_KNOWN_PREFIXES = ("/.well-known/acme-challenge", "/.well-known/pki-validation", "/.well-known/security.txt")
CRITICAL_PATH_HINTS = ("/admin", "/auth", "/oauth")


@dataclass(frozen=True)
class HuntCandidate:
    candidate_id: str
    host: str
    target_url: str
    capability: str
    reason: str
    priority: int
    policy_verdict: str
    policy_reason: str
    suggested_tool: str | None = None
    parameter: str | None = None
    severity_tier: str = "medium"
    risk_class: str = "recon"
    perspective: str = "surface_discovery"
    scope_verdict: str = "unscoped"
    scope_reason: str = ""


class HuntModeEngine:
    """Menghasilkan kandidat pemburuan terarah lintas severity dengan guardrails Scope & PolicyEngine."""

    def __init__(self, registry: PluginRegistry, policy_engine: PolicyEngine) -> None:
        self.registry = registry
        self.policy_engine = policy_engine

    def _evaluate_cap(self, capability: str, security_policy: ProjectSecurityPolicy) -> tuple[str, str, str | None]:
        candidates = self.registry.resolve_capability(capability)
        if not candidates:
            return "denied", f"No APPROVED plugin available for capability '{capability}'", None
        plugin, cap_spec = candidates[0]
        decision = self.policy_engine.evaluate_capability(security_policy, plugin, cap_spec)
        return decision.verdict, decision.reason, plugin.tool_key

    def _check_scope(
        self,
        host: str,
        target_url: str,
        scope_snapshot: ScopeSnapshot | None,
        scope_engine: Any | None,
    ) -> tuple[str, str]:
        if scope_snapshot is None and scope_engine is None:
            return "unscoped", "no_scope_guard_attached"

        normalized_host = host.lower().rstrip(".")

        if scope_snapshot is not None:
            for pattern in scope_snapshot.exclude_host_regexes:
                if re.search(pattern, normalized_host, re.IGNORECASE):
                    return "out_of_scope", f"excluded_by_scope_snapshot:{pattern}"
            if not scope_snapshot.include_host_regexes:
                return "out_of_scope", "empty_scope_snapshot_includes"
            if not any(re.search(pattern, normalized_host, re.IGNORECASE) for pattern in scope_snapshot.include_host_regexes):
                return "out_of_scope", "host_not_matched_in_scope_snapshot"

        if scope_engine is not None:
            try:
                res = scope_engine.validate(target_url)
            except ScopeBlockedError as exc:
                return "out_of_scope", f"scope_engine_blocked:{exc}"
            if not res.allowed:
                return "out_of_scope", f"scope_engine_denied:{res.reason or 'out_of_scope'}"

        return "in_scope", "scope_verified"

    def _maybe_append(
        self,
        out: list[HuntCandidate],
        seen: set[tuple[str, str, str | None, str]],
        *,
        candidate_id: str,
        host: str,
        target_url: str,
        capability: str,
        reason: str,
        priority: int,
        security_policy: ProjectSecurityPolicy,
        scope_snapshot: ScopeSnapshot | None,
        scope_engine: Any | None,
        include_blocked: bool,
        parameter: str | None = None,
        severity_tier: str = "medium",
        risk_class: str = "recon",
        perspective: str = "surface_discovery",
    ) -> None:
        dedup_key = (host, capability, parameter, risk_class)
        if dedup_key in seen:
            return
        seen.add(dedup_key)

        scope_verdict, scope_reason = self._check_scope(host, target_url, scope_snapshot, scope_engine)
        if scope_verdict == "out_of_scope" and not include_blocked:
            return

        if scope_verdict == "out_of_scope":
            verdict, policy_reason, tool = "denied", f"scope_blocked:{scope_reason}", None
        else:
            verdict, policy_reason, tool = self._evaluate_cap(capability, security_policy)

        out.append(
            HuntCandidate(
                candidate_id=candidate_id,
                host=host,
                target_url=target_url,
                capability=capability,
                reason=reason,
                priority=priority,
                policy_verdict=verdict,
                policy_reason=policy_reason,
                suggested_tool=tool,
                parameter=parameter,
                severity_tier=severity_tier,
                risk_class=risk_class,
                perspective=perspective,
                scope_verdict=scope_verdict,
                scope_reason=scope_reason,
            )
        )

    def generate_candidates(
        self,
        bus: UniversalDataBus,
        security_policy: ProjectSecurityPolicy,
        new_assets: list[str] | None = None,
        scope_snapshot: ScopeSnapshot | None = None,
        scope_engine: Any | None = None,
        include_blocked: bool = False,
    ) -> list[HuntCandidate]:
        out: list[HuntCandidate] = []
        seen: set[tuple[str, str, str | None, str]] = set()

        # 1. Aset baru hasil delta diff (Low / Recon)
        for asset_key in sorted(new_assets or []):
            host = asset_key.removeprefix("asset:").lower().rstrip(".")
            if not host:
                continue
            self._maybe_append(
                out,
                seen,
                candidate_id=f"hunt_probe_{host}",
                host=host,
                target_url=f"https://{host}/",
                capability="http_probe",
                reason="new_asset_in_delta_diff",
                priority=80,
                security_policy=security_policy,
                scope_snapshot=scope_snapshot,
                scope_engine=scope_engine,
                include_blocked=include_blocked,
                severity_tier="low",
                risk_class="recon",
                perspective="surface_discovery",
            )

        def _format_netloc(host_val: str, port_val: int, scheme_val: str) -> str:
            host_disp = f"[{host_val}]" if ":" in host_val else host_val
            if (scheme_val == "https" and port_val != 443) or (scheme_val == "http" and port_val != 80):
                return f"{host_disp}:{port_val}"
            return host_disp

        hosts_with_findings = {
            f.target_key.split(":", 2)[1]
            for f in bus.findings.values()
            if f.target_key.startswith("endpoint:")
        }

        def _exploitability_boost(host_val: str, path_val: str) -> int:
            boost = 0
            if len(bus.tool_runs_by_asset.get(host_val, set())) >= 2:
                boost += 3
            lp = path_val.lower()
            if any(k in lp for k in ("/api/", "/graphql", "/v1/", "/v2/")):
                boost += 3
            if host_val in hosts_with_findings:
                boost += 4
            return boost

        # 2. Analisis parameter query dari multi-perspektif (Medium, High, Critical)
        for param in sorted(bus.parameters.values(), key=lambda p: p.canonical_dedup_key):
            pname = param.name.lower()
            ep_obj = bus.endpoints.get(param.endpoint_key)
            if ep_obj is not None:
                host, port, path = ep_obj.host, ep_obj.port, ep_obj.path
            else:
                parts = param.endpoint_key.split(":", 4)
                if len(parts) < 5 or not parts[2].isdigit():
                    continue
                _, host, port_str, _, path = parts
                port = int(port_str)

            scheme = "https" if port == 443 else "http"
            netloc = _format_netloc(host, port, scheme)
            url = f"{scheme}://{netloc}{path}?{param.name}=POLEAXE_PROBE"
            ep_hash = int(hashlib.sha256(param.endpoint_key.encode("utf-8")).hexdigest()[:8], 16) % 10000
            sig_boost = _exploitability_boost(host, path)

            if pname in SENSITIVE_PARAM_HINTS:
                self._maybe_append(
                    out,
                    seen,
                    candidate_id=f"hunt_xss_{host}_{param.name}_{ep_hash}",
                    host=host,
                    target_url=url,
                    capability="xss_targeted_validation",
                    reason=f"sensitive_query_parameter:{param.name}",
                    priority=min(100, 95 + sig_boost),
                    security_policy=security_policy,
                    scope_snapshot=scope_snapshot,
                    scope_engine=scope_engine,
                    include_blocked=include_blocked,
                    parameter=param.name,
                    severity_tier="high",
                    risk_class="injection",
                    perspective="injection",
                )

            if pname in ACCESS_CONTROL_PARAM_HINTS:
                self._maybe_append(
                    out,
                    seen,
                    candidate_id=f"hunt_idor_{host}_{param.name}_{ep_hash}",
                    host=host,
                    target_url=url,
                    capability="http_probe",
                    reason=f"idor_access_control_parameter:{param.name}",
                    priority=min(100, 88 + sig_boost),
                    security_policy=security_policy,
                    scope_snapshot=scope_snapshot,
                    scope_engine=scope_engine,
                    include_blocked=include_blocked,
                    parameter=param.name,
                    severity_tier="high",
                    risk_class="auth_access",
                    perspective="access_control",
                )

            if pname in REDIRECT_SSRF_PARAM_HINTS:
                self._maybe_append(
                    out,
                    seen,
                    candidate_id=f"hunt_redir_{host}_{param.name}_{ep_hash}",
                    host=host,
                    target_url=url,
                    capability="http_probe",
                    reason=f"redirect_or_ssrf_parameter:{param.name}",
                    priority=min(100, 78 + sig_boost),
                    security_policy=security_policy,
                    scope_snapshot=scope_snapshot,
                    scope_engine=scope_engine,
                    include_blocked=include_blocked,
                    parameter=param.name,
                    severity_tier="medium",
                    risk_class="misconfig_low_med",
                    perspective="redirect_ssrf",
                )

            if pname in CRITICAL_AUTH_PARAM_HINTS and any(h in path.lower() for h in CRITICAL_PATH_HINTS):
                self._maybe_append(
                    out,
                    seen,
                    candidate_id=f"hunt_crit_auth_{host}_{param.name}_{ep_hash}",
                    host=host,
                    target_url=url,
                    capability="http_probe",
                    reason=f"critical_auth_boundary_parameter:{param.name}",
                    priority=min(100, 98 + sig_boost),
                    security_policy=security_policy,
                    scope_snapshot=scope_snapshot,
                    scope_engine=scope_engine,
                    include_blocked=include_blocked,
                    parameter=param.name,
                    severity_tier="critical",
                    risk_class="auth_access",
                    perspective="privilege_boundary",
                )

        # 3. Analisis path endpoint (Low recon & Medium misconfiguration)
        for ep in sorted(bus.endpoints.values(), key=lambda e: e.canonical_dedup_key):
            scheme = "https" if ep.port == 443 else "http"
            netloc = _format_netloc(ep.host, ep.port, scheme)
            ep_url = f"{scheme}://{netloc}{ep.path}"
            ep_hash = int(hashlib.sha256(ep.canonical_dedup_key.encode("utf-8")).hexdigest()[:8], 16) % 10000
            lower_path = ep.path.lower()
            is_benign_well_known = any(lower_path.startswith(bp) for bp in BENIGN_WELL_KNOWN_PREFIXES)
            sig_boost = _exploitability_boost(ep.host, ep.path)

            if (not is_benign_well_known) and any(hint in lower_path for hint in MISCONFIG_PATH_HINTS):
                self._maybe_append(
                    out,
                    seen,
                    candidate_id=f"hunt_misconfig_{ep.host}_{ep_hash}",
                    host=ep.host,
                    target_url=ep_url,
                    capability="http_probe",
                    reason=f"misconfig_or_debug_path:{ep.path}",
                    priority=min(100, 72 + sig_boost),
                    security_policy=security_policy,
                    scope_snapshot=scope_snapshot,
                    scope_engine=scope_engine,
                    include_blocked=include_blocked,
                    severity_tier="medium",
                    risk_class="misconfig_low_med",
                    perspective="misconfiguration",
                )

            if any(hint in lower_path for hint in SENSITIVE_PATH_HINTS):
                self._maybe_append(
                    out,
                    seen,
                    candidate_id=f"hunt_hist_{ep.host}_{ep_hash}",
                    host=ep.host,
                    target_url=ep_url,
                    capability="historical_url_mining",
                    reason=f"sensitive_endpoint_path:{ep.path}",
                    priority=min(100, 70 + sig_boost),
                    security_policy=security_policy,
                    scope_snapshot=scope_snapshot,
                    scope_engine=scope_engine,
                    include_blocked=include_blocked,
                    severity_tier="low",
                    risk_class="recon",
                    perspective="surface_discovery",
                )

        out.sort(key=lambda c: (-c.priority, c.candidate_id))
        return out
