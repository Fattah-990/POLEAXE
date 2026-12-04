from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from ..plugins.registry import CapabilitySpec, PluginRecord, PluginStageStatus, RiskClass


class EngagementMode(str, Enum):
    COMPLIANCE_SAFE = "compliance_safe"
    BUG_BOUNTY_PENTEST = "bug_bounty_pentest"
    FULL_LAB_REDTEAM = "full_lab_redteam"


@dataclass(frozen=True)
class PlatformGuardrails:
    enforce_dual_plane_isolation: bool = True
    enforce_egress_gateway: bool = True
    enforce_secret_redaction: bool = True
    enforce_audit_chain: bool = True
    enforce_kill_switch: bool = True


@dataclass(frozen=True)
class ProjectSecurityPolicy:
    project_id: str
    mode: EngagementMode = EngagementMode.BUG_BOUNTY_PENTEST
    approved_active_capabilities: tuple[str, ...] = ()
    approved_run_capabilities: tuple[str, ...] = ()
    explicit_lab_authorization: bool = False
    mfa_verified: bool = False
    per_host_rate_limit_req_per_sec: float = 10.0
    guardrails: PlatformGuardrails = field(default_factory=PlatformGuardrails)


@dataclass(frozen=True)
class CapabilityDecision:
    capability: str
    tool_key: str
    risk_class: RiskClass
    verdict: str
    reason: str


class PolicyEngine:
    def evaluate_capability(
        self,
        policy: ProjectSecurityPolicy,
        plugin: PluginRecord,
        cap: CapabilitySpec,
    ) -> CapabilityDecision:
        g = policy.guardrails
        if not (
            g.enforce_dual_plane_isolation
            and g.enforce_egress_gateway
            and g.enforce_secret_redaction
            and g.enforce_audit_chain
            and g.enforce_kill_switch
        ):
            return CapabilityDecision(
                capability=cap.name,
                tool_key=plugin.tool_key,
                risk_class=cap.risk_class,
                verdict="denied",
                reason="Invariant violation: platform guardrails must remain active across all engagement modes",
            )

        if plugin.status != PluginStageStatus.APPROVED:
            return CapabilityDecision(
                capability=cap.name,
                tool_key=plugin.tool_key,
                risk_class=cap.risk_class,
                verdict="denied",
                reason=f"Plugin '{plugin.tool_key}' is not APPROVED (status={plugin.status.value})",
            )

        if plugin.trust_tier.value == "experimental" and cap.name not in policy.approved_run_capabilities:
            return CapabilityDecision(
                capability=cap.name,
                tool_key=plugin.tool_key,
                risk_class=cap.risk_class,
                verdict="requires_approval",
                reason="Plugin tier 'experimental' requires explicit per-run approval",
            )

        mode = policy.mode
        rc = cap.risk_class

        if mode == EngagementMode.COMPLIANCE_SAFE:
            if rc in (RiskClass.PASSIVE, RiskClass.LOW_IMPACT_ACTIVE):
                return CapabilityDecision(
                    capability=cap.name,
                    tool_key=plugin.tool_key,
                    risk_class=rc,
                    verdict="allowed",
                    reason="Allowed in compliance_safe mode (passive / low-impact)",
                )
            return CapabilityDecision(
                capability=cap.name,
                tool_key=plugin.tool_key,
                risk_class=rc,
                verdict="denied",
                reason=f"Risk class '{rc.value}' is denied in compliance_safe mode",
            )

        if mode == EngagementMode.BUG_BOUNTY_PENTEST:
            if rc in (RiskClass.PASSIVE, RiskClass.LOW_IMPACT_ACTIVE):
                return CapabilityDecision(
                    capability=cap.name,
                    tool_key=plugin.tool_key,
                    risk_class=rc,
                    verdict="allowed",
                    reason="Automatically allowed in bug_bounty_pentest mode",
                )
            if rc == RiskClass.ACTIVE:
                if cap.name in policy.approved_active_capabilities or cap.name in policy.approved_run_capabilities:
                    return CapabilityDecision(
                        capability=cap.name,
                        tool_key=plugin.tool_key,
                        risk_class=rc,
                        verdict="allowed",
                        reason="Active capability pre-approved in project preset",
                    )
                return CapabilityDecision(
                    capability=cap.name,
                    tool_key=plugin.tool_key,
                    risk_class=rc,
                    verdict="requires_approval",
                    reason="Active capability requires project preset or per-run approval",
                )
            if cap.name in policy.approved_run_capabilities:
                return CapabilityDecision(
                    capability=cap.name,
                    tool_key=plugin.tool_key,
                    risk_class=rc,
                    verdict="allowed",
                    reason="Controlled validation explicitly approved for this run",
                )
            return CapabilityDecision(
                capability=cap.name,
                tool_key=plugin.tool_key,
                risk_class=rc,
                verdict="requires_approval",
                reason="High-risk controlled validation requires explicit human approval per run",
            )

        if not (policy.explicit_lab_authorization and policy.mfa_verified):
            return CapabilityDecision(
                capability=cap.name,
                tool_key=plugin.tool_key,
                risk_class=rc,
                verdict="denied",
                reason="Mode full_lab_redteam requires explicit_lab_authorization and mfa_verified",
            )

        if rc == RiskClass.CONTROLLED_VALIDATION and cap.name not in policy.approved_run_capabilities:
            return CapabilityDecision(
                capability=cap.name,
                tool_key=plugin.tool_key,
                risk_class=rc,
                verdict="requires_approval",
                reason="Controlled validation still requires explicit human approval prior to execution",
            )

        return CapabilityDecision(
            capability=cap.name,
            tool_key=plugin.tool_key,
            risk_class=rc,
            verdict="allowed",
            reason="Allowed in full_lab_redteam mode (platform guardrails enforced)",
        )

    def preview_plan(
        self,
        policy: ProjectSecurityPolicy,
        steps: list[tuple[PluginRecord, CapabilitySpec]],
    ) -> list[CapabilityDecision]:
        return [self.evaluate_capability(policy, plugin, cap) for plugin, cap in steps]
