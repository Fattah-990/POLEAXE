from __future__ import annotations

from dataclasses import dataclass

from apps.api.app.databus.bus import UniversalDataBus
from apps.api.app.plugins.registry import PluginRegistry
from apps.api.app.policy.engine import PolicyEngine, ProjectSecurityPolicy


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

SENSITIVE_PATH_HINTS = ("/api/", "/admin", "/auth", "/oauth", "/export", "/profile", "/debug")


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


class HuntModeEngine:
    """Menghasilkan kandidat pemburuan terarah dari data bus & delta diff dengan guardrails PolicyEngine."""

    def __init__(self, registry: PluginRegistry, policy_engine: PolicyEngine) -> None:
        self.registry = registry
        self.policy_engine = policy_engine

    def _evaluate_cap(self, capability: str, security_policy: ProjectSecurityPolicy) -> tuple[str, str, str | None]:
        candidates = self.registry.resolve_capability(capability)
        if not candidates:
            return "denied", f"Tidak ada plugin APPROVED untuk capability '{capability}'", None
        plugin, cap_spec = candidates[0]
        decision = self.policy_engine.evaluate_capability(security_policy, plugin, cap_spec)
        return decision.verdict, decision.reason, plugin.tool_key

    def generate_candidates(
        self,
        bus: UniversalDataBus,
        security_policy: ProjectSecurityPolicy,
        new_assets: list[str] | None = None,
    ) -> list[HuntCandidate]:
        out: list[HuntCandidate] = []
        seen: set[tuple[str, str, str | None]] = set()

        for asset_key in sorted(new_assets or []):
            host = asset_key.removeprefix("asset:").lower().rstrip(".")
            if not host:
                continue
            key = (host, "http_probe", None)
            if key in seen:
                continue
            seen.add(key)
            verdict, reason, tool = self._evaluate_cap("http_probe", security_policy)
            out.append(
                HuntCandidate(
                    candidate_id=f"hunt_probe_{host}",
                    host=host,
                    target_url=f"https://{host}/",
                    capability="http_probe",
                    reason="new_asset_in_delta_diff",
                    priority=80,
                    policy_verdict=verdict,
                    policy_reason=reason,
                    suggested_tool=tool,
                )
            )

        for param in sorted(bus.parameters.values(), key=lambda p: p.canonical_dedup_key):
            pname = param.name.lower()
            if pname not in SENSITIVE_PARAM_HINTS:
                continue
            parts = param.endpoint_key.split(":", 4)
            if len(parts) < 5:
                continue
            _, host, port_str, _, path = parts
            port = int(port_str)
            scheme = "https" if port == 443 else "http"
            netloc = f"{host}:{port}" if (scheme == "https" and port != 443) or (scheme == "http" and port != 80) else host
            url = f"{scheme}://{netloc}{path}?{param.name}=POLEAXE_PROBE"

            key = (host, "xss_targeted_validation", param.name)
            if key in seen:
                continue
            seen.add(key)
            verdict, reason, tool = self._evaluate_cap("xss_targeted_validation", security_policy)
            out.append(
                HuntCandidate(
                    candidate_id=f"hunt_xss_{host}_{param.name}_{abs(hash(param.endpoint_key)) % 10000}",
                    host=host,
                    target_url=url,
                    capability="xss_targeted_validation",
                    reason=f"sensitive_query_parameter:{param.name}",
                    priority=95,
                    policy_verdict=verdict,
                    policy_reason=reason,
                    suggested_tool=tool,
                    parameter=param.name,
                )
            )

        for ep in sorted(bus.endpoints.values(), key=lambda e: e.canonical_dedup_key):
            if any(hint in ep.path.lower() for hint in SENSITIVE_PATH_HINTS):
                key = (ep.host, "historical_url_mining", None)
                if key in seen:
                    continue
                seen.add(key)
                verdict, reason, tool = self._evaluate_cap("historical_url_mining", security_policy)
                scheme = "https" if ep.port == 443 else "http"
                out.append(
                    HuntCandidate(
                        candidate_id=f"hunt_hist_{ep.host}_{abs(hash(ep.canonical_dedup_key)) % 10000}",
                        host=ep.host,
                        target_url=f"{scheme}://{ep.host}{ep.path}",
                        capability="historical_url_mining",
                        reason=f"sensitive_endpoint_path:{ep.path}",
                        priority=70,
                        policy_verdict=verdict,
                        policy_reason=reason,
                        suggested_tool=tool,
                    )
                )

        out.sort(key=lambda c: (-c.priority, c.candidate_id))
        return out
