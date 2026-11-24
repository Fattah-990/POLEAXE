from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse


SCHEMA_VERSION = "1.0"


class ConfidenceState(str, Enum):
    OBSERVED = "observed"
    INFERRED = "inferred"
    VERIFIED = "verified"


@dataclass(frozen=True)
class Provenance:
    job_id: str
    project_id: str
    scope_snapshot_id: str
    tool_key: str
    plugin_version: str
    observed_at: float = field(default_factory=time.time)


@dataclass(frozen=True)
class EvidenceRecord:
    evidence_id: str
    sha256: str
    content_type: str
    raw_snippet: str
    provenance: Provenance


@dataclass(frozen=True)
class ObservationRecord:
    observation_id: str
    entity_type: str
    canonical_dedup_key: str
    raw_record: dict[str, Any]
    evidence_id: str | None
    provenance: Provenance


@dataclass
class AssetEntity:
    canonical_dedup_key: str
    host: str
    ips: set[str] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)


@dataclass
class ServiceEntity:
    canonical_dedup_key: str
    host: str
    port: int
    protocol: str = "tcp"
    scheme: str = ""
    status_code: int | None = None
    title: str = ""
    technologies: set[str] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)


@dataclass
class EndpointEntity:
    canonical_dedup_key: str
    host: str
    port: int
    method: str
    path: str
    sources: set[str] = field(default_factory=set)


@dataclass
class ParameterEntity:
    canonical_dedup_key: str
    endpoint_key: str
    name: str
    location: str  # query | body | header | path
    sources: set[str] = field(default_factory=set)


@dataclass
class FindingEntity:
    canonical_dedup_key: str
    title: str
    category: str
    severity: str
    target_key: str
    confidence_state: ConfidenceState = ConfidenceState.OBSERVED
    evidence_ids: list[str] = field(default_factory=list)
    sources: set[str] = field(default_factory=set)


def normalize_url_parts(raw_url: str) -> tuple[str, str, int, str, list[str]]:
    parsed = urlparse(raw_url if "://" in raw_url else f"http://{raw_url}")
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    query_params = sorted({k for k, _ in parse_qsl(parsed.query, keep_blank_values=True) if k})
    return scheme, host, port, path, query_params


class UniversalDataBus:
    """Data Bus kanonis ber-versi dengan pemisahan Observation, Evidence, dan Finding (ADR-003, ADR-007)."""

    def __init__(self, project_id: str) -> None:
        self.project_id = project_id
        self._lock = threading.RLock()
        self.observations: list[ObservationRecord] = []
        self.evidence: dict[str, EvidenceRecord] = {}
        self.assets: dict[str, AssetEntity] = {}
        self.services: dict[str, ServiceEntity] = {}
        self.endpoints: dict[str, EndpointEntity] = {}
        self.parameters: dict[str, ParameterEntity] = {}
        self.findings: dict[str, FindingEntity] = {}
        self.tool_runs_by_asset: dict[str, set[str]] = {}
        self.capability_runs_by_asset: dict[str, set[str]] = {}

    def record_evidence(self, raw_text: str, content_type: str, provenance: Provenance) -> EvidenceRecord:
        digest = hashlib.sha256(raw_text.encode("utf-8", errors="replace")).hexdigest()
        ev_id = f"ev_{digest[:16]}"
        with self._lock:
            if ev_id not in self.evidence:
                self.evidence[ev_id] = EvidenceRecord(
                    evidence_id=ev_id,
                    sha256=digest,
                    content_type=content_type,
                    raw_snippet=raw_text[:4096],
                    provenance=provenance,
                )
            return self.evidence[ev_id]

    def _append_observation(
        self,
        entity_type: str,
        dedup_key: str,
        raw_record: dict[str, Any],
        provenance: Provenance,
        evidence_id: str | None = None,
    ) -> ObservationRecord:
        obs = ObservationRecord(
            observation_id=f"obs_{uuid.uuid4().hex[:12]}",
            entity_type=entity_type,
            canonical_dedup_key=dedup_key,
            raw_record=raw_record,
            evidence_id=evidence_id,
            provenance=provenance,
        )
        self.observations.append(obs)
        return obs

    def ingest_canonical_record(self, record: dict[str, Any], provenance: Provenance) -> None:
        """Menerima record kanonis dari parser plugin dan melakukan deduplikasi tanpa menghapus Observation."""
        if record.get("schema_version") != SCHEMA_VERSION:
            raise ValueError(f"Unsupported canonical schema_version: {record.get('schema_version')}")

        rtype = record["entity_type"]
        raw_ev = record.get("raw_evidence")
        ev_id = self.record_evidence(str(raw_ev), "text/plain", provenance).evidence_id if raw_ev else None

        with self._lock:
            if rtype == "service":
                scheme, host, port, path, _ = normalize_url_parts(record["url"])
                asset_key = f"asset:{host}"
                self.assets.setdefault(asset_key, AssetEntity(canonical_dedup_key=asset_key, host=host)).sources.add(
                    provenance.tool_key
                )
                self.tool_runs_by_asset.setdefault(host, set()).add(provenance.tool_key)

                svc_key = f"service:{host}:{port}/tcp"
                svc = self.services.setdefault(
                    svc_key,
                    ServiceEntity(canonical_dedup_key=svc_key, host=host, port=port, scheme=scheme),
                )
                svc.scheme = scheme or svc.scheme
                if record.get("status_code") is not None:
                    svc.status_code = int(record["status_code"])
                if record.get("title"):
                    svc.title = str(record["title"])
                svc.technologies.update(record.get("technologies", []))
                svc.sources.add(provenance.tool_key)
                self._append_observation("service", svc_key, record, provenance, ev_id)

                ep_key = f"endpoint:{host}:{port}:GET:{path}"
                ep = self.endpoints.setdefault(
                    ep_key,
                    EndpointEntity(canonical_dedup_key=ep_key, host=host, port=port, method="GET", path=path),
                )
                ep.sources.add(provenance.tool_key)

            elif rtype == "port":
                host = str(record["host"]).lower().rstrip(".")
                port = int(record["port"])
                proto = str(record.get("protocol", "tcp")).lower()
                asset_key = f"asset:{host}"
                self.assets.setdefault(asset_key, AssetEntity(canonical_dedup_key=asset_key, host=host)).sources.add(
                    provenance.tool_key
                )
                self.tool_runs_by_asset.setdefault(host, set()).add(provenance.tool_key)

                svc_key = f"service:{host}:{port}/{proto}"
                svc = self.services.setdefault(
                    svc_key,
                    ServiceEntity(canonical_dedup_key=svc_key, host=host, port=port, protocol=proto),
                )
                svc.sources.add(provenance.tool_key)
                self._append_observation("port", svc_key, record, provenance, ev_id)

            elif rtype == "endpoint":
                _, host, port, path, query_params = normalize_url_parts(record["url"])
                method = str(record.get("method", "GET")).upper()
                asset_key = f"asset:{host}"
                self.assets.setdefault(asset_key, AssetEntity(canonical_dedup_key=asset_key, host=host)).sources.add(
                    provenance.tool_key
                )
                self.tool_runs_by_asset.setdefault(host, set()).add(provenance.tool_key)

                ep_key = f"endpoint:{host}:{port}:{method}:{path}"
                ep = self.endpoints.setdefault(
                    ep_key,
                    EndpointEntity(canonical_dedup_key=ep_key, host=host, port=port, method=method, path=path),
                )
                ep.sources.add(provenance.tool_key)
                self._append_observation("endpoint", ep_key, record, provenance, ev_id)

                for param_name in query_params:
                    p_key = f"param:{ep_key}:query:{param_name}"
                    param = self.parameters.setdefault(
                        p_key,
                        ParameterEntity(
                            canonical_dedup_key=p_key,
                            endpoint_key=ep_key,
                            name=param_name,
                            location="query",
                        ),
                    )
                    param.sources.add(provenance.tool_key)

            elif rtype == "finding":
                # Scanner otomatis tidak pernah boleh mempromosikan temuan langsung menjadi VERIFIED (ADR-007)
                requested_state = str(record.get("confidence_state", "observed")).lower()
                safe_state = (
                    ConfidenceState.INFERRED
                    if requested_state == ConfidenceState.INFERRED.value
                    else ConfidenceState.OBSERVED
                )
                _, host, port, path, _ = normalize_url_parts(record["url"])
                self.tool_runs_by_asset.setdefault(host, set()).add(provenance.tool_key)
                param = str(record.get("parameter") or "")
                cat = str(record["category"]).lower()
                f_key = f"finding:{cat}:{host}:{port}:{path}:{param}"
                finding = self.findings.setdefault(
                    f_key,
                    FindingEntity(
                        canonical_dedup_key=f_key,
                        title=str(record["title"]),
                        category=cat,
                        severity=str(record.get("severity", "info")).lower(),
                        target_key=f"endpoint:{host}:{port}:GET:{path}",
                        confidence_state=safe_state,
                    ),
                )
                if ev_id and ev_id not in finding.evidence_ids:
                    finding.evidence_ids.append(ev_id)
                finding.sources.add(provenance.tool_key)
                self._append_observation("finding", f_key, record, provenance, ev_id)

    def promote_finding_verified(self, finding_key: str, reviewer_id: str) -> FindingEntity:
        """Promosi ke VERIFIED hanya melalui human review/approval eksplisit (ADR-007 & ADR-008)."""
        with self._lock:
            f = self.findings[finding_key]
            if not f.evidence_ids:
                raise ValueError("Finding tidak dapat diverifikasi tanpa EvidenceRecord")
            f.confidence_state = ConfidenceState.VERIFIED
            return f

    def build_attack_surface_graph(self) -> dict[str, Any]:
        """Menghasilkan Attack Surface Graph terstruktur (nodes + edges) dari entitas kanonis."""
        with self._lock:
            nodes: list[dict[str, Any]] = []
            edges: list[dict[str, str]] = []

            for a in self.assets.values():
                nodes.append({"id": a.canonical_dedup_key, "type": "asset", "label": a.host, "sources": sorted(a.sources)})
            for s in self.services.values():
                nodes.append({"id": s.canonical_dedup_key, "type": "service", "label": f"{s.host}:{s.port}", "status": s.status_code})
                edges.append({"from": f"asset:{s.host}", "to": s.canonical_dedup_key, "rel": "exposes_service"})
            for e in self.endpoints.values():
                nodes.append({"id": e.canonical_dedup_key, "type": "endpoint", "label": f"{e.method} {e.path}"})
                edges.append({"from": f"asset:{e.host}", "to": e.canonical_dedup_key, "rel": "serves_endpoint"})
            for p in self.parameters.values():
                nodes.append({"id": p.canonical_dedup_key, "type": "parameter", "label": p.name})
                edges.append({"from": p.endpoint_key, "to": p.canonical_dedup_key, "rel": "accepts_param"})
            for f in self.findings.values():
                nodes.append({"id": f.canonical_dedup_key, "type": "finding", "label": f.title, "state": f.confidence_state.value})
                edges.append({"from": f.target_key, "to": f.canonical_dedup_key, "rel": "has_finding"})

            return {"nodes": nodes, "edges": edges}

    def snapshot_keys(self) -> dict[str, set[str]]:
        with self._lock:
            return {
                "assets": set(self.assets.keys()),
                "services": set(self.services.keys()),
                "endpoints": set(self.endpoints.keys()),
                "parameters": set(self.parameters.keys()),
                "findings": set(self.findings.keys()),
            }

    @staticmethod
    def compute_delta_diff(before: dict[str, set[str]], after: dict[str, set[str]]) -> dict[str, dict[str, list[str]]]:
        diff: dict[str, dict[str, list[str]]] = {}
        for category in ("assets", "services", "endpoints", "parameters", "findings"):
            b = before.get(category, set())
            a = after.get(category, set())
            diff[category] = {
                "new": sorted(a - b),
                "removed": sorted(b - a),
            }
        return diff

    def record_capability_run(self, host: str, capability: str) -> None:
        with self._lock:
            h = host.lower().rstrip(".")
            self.capability_runs_by_asset.setdefault(h, set()).add(capability)

    def coverage_matrix(self, expected_tools: tuple[str, ...] = ("httpx", "naabu", "gau", "dalfox")) -> dict[str, dict[str, bool]]:
        """Menunjukkan cakupan tool yang sudah dieksekusi per host aset."""
        with self._lock:
            matrix: dict[str, dict[str, bool]] = {}
            for asset in self.assets.values():
                ran = self.tool_runs_by_asset.get(asset.host, set())
                matrix[asset.host] = {tool: (tool in ran) for tool in expected_tools}
            return matrix

    def extended_coverage_matrix(
        self,
        expected_capabilities: tuple[str, ...] = (
            "http_probe",
            "port_scan_connect",
            "historical_url_mining",
            "xss_targeted_validation",
        ),
    ) -> dict[str, dict[str, Any]]:
        """Menyajikan cakupan tool sekaligus capability per host aset beserta persentase cakupan."""
        with self._lock:
            result: dict[str, dict[str, Any]] = {}
            for asset in self.assets.values():
                ran_tools = sorted(self.tool_runs_by_asset.get(asset.host, set()))
                ran_caps = self.capability_runs_by_asset.get(asset.host, set())
                cap_map = {cap: (cap in ran_caps) for cap in expected_capabilities}
                covered_count = sum(1 for v in cap_map.values() if v)
                ratio = round(covered_count / len(expected_capabilities), 2) if expected_capabilities else 0.0
                result[asset.host] = {
                    "tools": ran_tools,
                    "capabilities": cap_map,
                    "capability_coverage_ratio": ratio,
                }
            return result
