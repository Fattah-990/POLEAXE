from __future__ import annotations

from dataclasses import dataclass, field

from apps.api.app.databus.bus import ConfidenceState, UniversalDataBus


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


class IntelligenceCorrelator:
    """Mengorelasikan Observation, Service, Endpoint, Parameter, dan Finding lintas tool."""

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
                )
            )

        clusters.sort(key=lambda c: (-c.risk_score, c.host))
        return clusters
