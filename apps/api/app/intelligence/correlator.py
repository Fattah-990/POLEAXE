from __future__ import annotations

from dataclasses import dataclass, field

from apps.api.app.databus.bus import ConfidenceState, UniversalDataBus
from apps.api.app.hunt.engine import (
    ACCESS_CONTROL_PARAM_HINTS,
    CRITICAL_AUTH_PARAM_HINTS,
    CRITICAL_PATH_HINTS,
    MISCONFIG_PATH_HINTS,
    REDIRECT_SSRF_PARAM_HINTS,
    SENSITIVE_PARAM_HINTS,
)


SEVERITY_ORDER = ("none", "low", "medium", "high", "critical")


@dataclass
class CorrelationCluster:
    cluster_id: str
    host: str
    risk_score: int
    tools_involved: list[str] = field(default_factory=list)
    endpoint_count: int = 0
    parameter_count: int = 0
    finding_keys: list[str] = field(default_factory=list)
    confidence_states: list[str] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)
    severity_breakdown: dict[str, int] = field(default_factory=lambda: {"low": 0, "medium": 0, "high": 0, "critical": 0})
    highest_severity: str = "none"
    surface_perspectives: list[str] = field(default_factory=list)
    verified_finding_count: int = 0
    unverified_finding_count: int = 0


class IntelligenceCorrelator:
    """Mengorelasikan Observation, Service, Endpoint, Parameter, dan Finding lintas tool & severity."""

    def correlate(self, bus: UniversalDataBus) -> list[CorrelationCluster]:
        clusters: list[CorrelationCluster] = []

        for host in sorted(bus.assets.keys()):
            hostname = host.removeprefix("asset:")
            tools = sorted(bus.tool_runs_by_asset.get(hostname, set()))
            eps = [e for e in bus.endpoints.values() if e.host == hostname]
            ep_keys = {e.canonical_dedup_key for e in eps}
            params = [p for p in bus.parameters.values() if p.endpoint_key in ep_keys]
            findings = [
                (k, f)
                for k, f in bus.findings.items()
                if f.target_key.startswith(f"endpoint:{hostname}:")
            ]

            score = 0
            signals: list[str] = []

            if len(tools) >= 2:
                score += 20
                signals.append("multi_tool_corroboration")
            if params:
                score += 25
                signals.append("parameterized_attack_surface")
            if findings:
                score += 35
                signals.append("active_or_observed_findings")
            if any(f.confidence_state == ConfidenceState.VERIFIED for _, f in findings):
                score += 20
                signals.append("human_verified_finding")

            sev_breakdown = {"low": 0, "medium": 0, "high": 0, "critical": 0}
            verified_count = 0
            unverified_count = 0
            for _, f in findings:
                raw_sev = str(getattr(f, "severity", "medium") or "medium").lower()
                if raw_sev in ("info", "informational"):
                    raw_sev = "low"
                if raw_sev in sev_breakdown:
                    sev_breakdown[raw_sev] += 1
                if f.confidence_state == ConfidenceState.VERIFIED:
                    verified_count += 1
                else:
                    unverified_count += 1

            highest_sev = "none"
            for tier in ("critical", "high", "medium", "low"):
                if sev_breakdown[tier] > 0:
                    highest_sev = tier
                    break

            perspectives: set[str] = set()
            if eps or tools:
                perspectives.add("surface_discovery")
            if any(any(h in e.path.lower() for h in MISCONFIG_PATH_HINTS) for e in eps):
                perspectives.add("misconfiguration")
            for p in params:
                pname = p.name.lower()
                if pname in SENSITIVE_PARAM_HINTS:
                    perspectives.add("injection")
                if pname in ACCESS_CONTROL_PARAM_HINTS:
                    perspectives.add("access_control")
                if pname in REDIRECT_SSRF_PARAM_HINTS:
                    perspectives.add("redirect_ssrf")
                if pname in CRITICAL_AUTH_PARAM_HINTS and any(
                    h in p.endpoint_key.lower() for h in CRITICAL_PATH_HINTS
                ):
                    perspectives.add("privilege_boundary")

            states = sorted({f.confidence_state.value for _, f in findings})
            clusters.append(
                CorrelationCluster(
                    cluster_id=f"corr_{hostname}",
                    host=hostname,
                    risk_score=min(score, 100),
                    tools_involved=tools,
                    endpoint_count=len(eps),
                    parameter_count=len(params),
                    finding_keys=[k for k, _ in findings],
                    confidence_states=states,
                    signals=signals,
                    severity_breakdown=sev_breakdown,
                    highest_severity=highest_sev,
                    surface_perspectives=sorted(perspectives),
                    verified_finding_count=verified_count,
                    unverified_finding_count=unverified_count,
                )
            )

        clusters.sort(key=lambda c: (-c.risk_score, c.host))
        return clusters
