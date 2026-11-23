from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from apps.api.app.plugins.registry import PluginRegistry
from apps.api.app.policy.engine import PolicyEngine, ProjectSecurityPolicy


FORBIDDEN_PLAYBOOK_KEYS = {"shell", "script", "bash", "sh", "raw_command", "exec"}


class PlaybookSecurityError(Exception):
    """Dilempar saat playbook mencoba menyisipkan arbitrary shell script."""


@dataclass(frozen=True)
class PlaybookStep:
    step_id: str
    capability: str
    depends_on: tuple[str, ...] = ()
    params: dict[str, Any] = field(default_factory=dict)


@dataclass
class StepExecutionState:
    step_id: str
    capability: str
    status: str = "pending"  # pending | completed | failed | blocked_dependency | awaiting_approval | denied
    tool_key: str | None = None
    output_summary: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


def parse_playbook_dict(raw: dict[str, Any]) -> list[PlaybookStep]:
    """Memvalidasi struktur playbook deklaratif tanpa arbitrary shell execution."""
    if not isinstance(raw, dict) or "steps" not in raw or not isinstance(raw["steps"], list):
        raise ValueError("Playbook harus memiliki daftar 'steps'")

    steps: list[PlaybookStep] = []
    seen_ids: set[str] = set()
    for item in raw["steps"]:
        if not isinstance(item, dict):
            raise ValueError("Setiap step playbook harus berupa objek")
        forbidden_found = FORBIDDEN_PLAYBOOK_KEYS.intersection({str(k).lower() for k in item.keys()})
        if forbidden_found:
            raise PlaybookSecurityError(
                f"Playbook dilarang memuat arbitrary shell field: {', '.join(sorted(forbidden_found))}"
            )

        sid = str(item.get("id") or item.get("step_id") or "").strip()
        cap = str(item.get("capability") or "").strip()
        if not sid or not cap:
            raise ValueError("Setiap step wajib memiliki 'id' dan 'capability'")
        if sid in seen_ids:
            raise ValueError(f"Duplikasi step id pada playbook: {sid}")
        seen_ids.add(sid)

        deps = tuple(str(d) for d in item.get("depends_on", []))
        params = dict(item.get("params", {}))
        steps.append(PlaybookStep(step_id=sid, capability=cap, depends_on=deps, params=params))

    # Validasi topological order & deteksi siklus dependensi
    _topological_sort(steps)
    return steps


def _topological_sort(steps: list[PlaybookStep]) -> list[PlaybookStep]:
    by_id = {s.step_id: s for s in steps}
    for s in steps:
        for dep in s.depends_on:
            if dep not in by_id:
                raise ValueError(f"Step '{s.step_id}' bergantung pada step tidak dikenal '{dep}'")

    visited: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    ordered: list[PlaybookStep] = []

    def dfs(node_id: str) -> None:
        state = visited.get(node_id, 0)
        if state == 1:
            raise ValueError(f"Siklus dependensi terdeteksi pada step '{node_id}'")
        if state == 2:
            return
        visited[node_id] = 1
        for dep in by_id[node_id].depends_on:
            dfs(dep)
        visited[node_id] = 2
        ordered.append(by_id[node_id])

    for s in steps:
        dfs(s.step_id)
    return ordered


StepRunnerFn = Callable[[PlaybookStep, str], dict[str, Any]]


class DAGEngine:
    """Orkestrator DAG dengan Policy Enforcement, Failure Isolation, dan Checkpoint Resume."""

    def __init__(self, registry: PluginRegistry, policy_engine: PolicyEngine) -> None:
        self.registry = registry
        self.policy_engine = policy_engine

    def run(
        self,
        steps: list[PlaybookStep],
        security_policy: ProjectSecurityPolicy,
        runner: StepRunnerFn,
        checkpoint: dict[str, StepExecutionState] | None = None,
        retry_failed: bool = False,
    ) -> dict[str, StepExecutionState]:
        ordered = _topological_sort(steps)
        states: dict[str, StepExecutionState] = dict(checkpoint or {})

        for step in ordered:
            prev = states.get(step.step_id)
            if prev is not None:
                if prev.status == "completed":
                    continue
                if prev.status == "failed" and not retry_failed:
                    continue

            # Cek apakah ada dependensi langsung yang gagal/terblokir (failure isolation antar cabang independen)
            failed_deps = [
                dep
                for dep in step.depends_on
                if states.get(dep) is not None and states[dep].status != "completed"
            ]
            if failed_deps:
                states[step.step_id] = StepExecutionState(
                    step_id=step.step_id,
                    capability=step.capability,
                    status="blocked_dependency",
                    error=f"Dependensi belum selesai: {', '.join(failed_deps)}",
                )
                continue

            candidates = self.registry.resolve_capability(step.capability)
            if not candidates:
                states[step.step_id] = StepExecutionState(
                    step_id=step.step_id,
                    capability=step.capability,
                    status="denied",
                    error=f"Tidak ada plugin APPROVED untuk capability '{step.capability}'",
                )
                continue

            plugin, cap_spec = candidates[0]
            decision = self.policy_engine.evaluate_capability(security_policy, plugin, cap_spec)
            if decision.verdict == "requires_approval":
                states[step.step_id] = StepExecutionState(
                    step_id=step.step_id,
                    capability=step.capability,
                    status="awaiting_approval",
                    tool_key=plugin.tool_key,
                    error=decision.reason,
                )
                continue
            if decision.verdict != "allowed":
                states[step.step_id] = StepExecutionState(
                    step_id=step.step_id,
                    capability=step.capability,
                    status="denied",
                    tool_key=plugin.tool_key,
                    error=decision.reason,
                )
                continue

            try:
                summary = runner(step, plugin.tool_key)
                states[step.step_id] = StepExecutionState(
                    step_id=step.step_id,
                    capability=step.capability,
                    status="completed",
                    tool_key=plugin.tool_key,
                    output_summary=summary,
                )
            except Exception as exc:
                states[step.step_id] = StepExecutionState(
                    step_id=step.step_id,
                    capability=step.capability,
                    status="failed",
                    tool_key=plugin.tool_key,
                    error=str(exc),
                )

        return states
