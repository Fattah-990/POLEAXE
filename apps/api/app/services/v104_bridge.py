from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.databus.bus import AssetEntity, Provenance, SCHEMA_VERSION, UniversalDataBus, normalize_url_parts
from app.models.models import Asset, AssetSource, Evidence, Finding, Job, JobApproval, Project
from app.plugins.registry import PluginRegistry
from app.policy.engine import EngagementMode, ProjectSecurityPolicy


TOOL_TO_CAPABILITY: dict[str, str] = {
    "httpx": "http_probe",
    "httpx_probe": "http_probe",
    "naabu": "port_scan_connect",
    "gau": "historical_url_mining",
    "katana": "historical_url_mining",
    "subfinder": "subdomain_discovery",
    "amass": "subdomain_discovery",
    "dnsx": "subdomain_discovery",
    "ffuf": "content_discovery",
    "nuclei": "misconfig_header_audit",
    "dalfox": "xss_targeted_validation",
    "sqlmap_limited": "sqli_targeted_validation",
}

TOOL_TO_RISK_CLASS: dict[str, str] = {
    "httpx": "recon",
    "httpx_probe": "recon",
    "naabu": "recon",
    "gau": "recon",
    "katana": "recon",
    "subfinder": "recon",
    "amass": "recon",
    "dnsx": "recon",
    "ffuf": "misconfig_low_med",
    "nuclei": "misconfig_low_med",
    "dalfox": "injection",
    "sqlmap_limited": "injection",
}

COMPLETED_JOB_STATUSES = {"Completed", "Succeeded", "Done", "Finished"}
VERIFIED_FINDING_STATUSES = {"verified", "confirmed"}


def _resolve_adapters_root() -> Path:
    candidates = [
        Path("packages/tool_adapters"),
        Path(__file__).resolve().parents[4] / "packages" / "tool_adapters",
        Path("/work/packages/tool_adapters"),
        Path("/app/packages/tool_adapters"),
    ]
    for path in candidates:
        if path.exists():
            return path
    return Path("packages/tool_adapters")


def build_v104_plugin_registry() -> PluginRegistry:
    reg = PluginRegistry(adapters_root=_resolve_adapters_root())
    reg.discover_all()
    for tool_key in ("httpx", "naabu", "gau", "dalfox"):
        if tool_key in reg.plugins:
            reg.verify_plugin(tool_key)
            reg.approve_plugin(tool_key)
    return reg


def _as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _record_tool_coverage(
    bus: UniversalDataBus,
    host: str,
    tool_key: str,
    endpoint_key: str | None = None,
) -> None:
    tkey = (tool_key or "").strip().lower()
    if not host or tkey not in TOOL_TO_CAPABILITY:
        return
    cap = TOOL_TO_CAPABILITY[tkey]
    rc = TOOL_TO_RISK_CLASS.get(tkey)
    bus.tool_runs_by_asset.setdefault(host, set()).add(tkey)
    bus.record_capability_run(host, cap, risk_class=rc)
    if endpoint_key and endpoint_key in bus.endpoints:
        bus.record_endpoint_coverage(endpoint_key, capability=cap, risk_class=rc)


def build_project_security_policy(
    db: Session,
    proj: Project,
    mfa_verified: bool = False,
) -> ProjectSecurityPolicy:
    now = datetime.now(timezone.utc)
    approvals = (
        db.query(JobApproval)
        .filter(
            JobApproval.project_id == proj.id,
            JobApproval.consumed_job_id.is_(None),
        )
        .all()
    )

    approved_caps: set[str] = set()
    for appr in approvals:
        if _as_utc(appr.expires_at) <= now:
            continue
        if appr.tool_key.startswith("reject:"):
            continue
        if appr.tool_key.startswith("cap:"):
            approved_caps.add(appr.tool_key.removeprefix("cap:"))
        elif appr.tool_key in TOOL_TO_CAPABILITY:
            approved_caps.add(TOOL_TO_CAPABILITY[appr.tool_key])

    mode = EngagementMode.BUG_BOUNTY_PENTEST
    assessment = (proj.assessment_type or "").lower()
    if any(k in assessment for k in ("recon", "compliance", "passive")):
        mode = EngagementMode.COMPLIANCE_SAFE
    elif any(k in assessment for k in ("private", "lab", "redteam")):
        mode = EngagementMode.FULL_LAB_REDTEAM

    return ProjectSecurityPolicy(
        project_id=proj.id,
        mode=mode,
        approved_run_capabilities=tuple(sorted(approved_caps)),
        explicit_lab_authorization=(mode == EngagementMode.FULL_LAB_REDTEAM and bool(proj.authorization_confirmed)),
        mfa_verified=bool(mfa_verified),
    )


def _normalize_finding_url(finding: Finding) -> str | None:
    ep_raw = (finding.endpoint or "").strip()
    aff_raw = (finding.affected_asset or "").strip()
    if "://" in ep_raw:
        return ep_raw
    if ep_raw and aff_raw:
        base = aff_raw if "://" in aff_raw else f"https://{aff_raw}"
        return f"{base.rstrip('/')}/{ep_raw.lstrip('/')}"
    if aff_raw:
        return aff_raw if "://" in aff_raw else f"https://{aff_raw}/"
    return None


def build_project_databus(db: Session, proj: Project) -> tuple[UniversalDataBus, list[str]]:
    bus = UniversalDataBus(project_id=proj.id)

    source_rows = (
        db.query(AssetSource.asset_id, AssetSource.source_type)
        .join(Asset, Asset.id == AssetSource.asset_id)
        .filter(Asset.project_id == proj.id)
        .all()
    )
    sources_by_asset: dict[str, set[str]] = {}
    for aid, stype in source_rows:
        if stype:
            sources_by_asset.setdefault(aid, set()).add(str(stype).strip().lower())

    assets = db.query(Asset).filter(Asset.project_id == proj.id).all()
    for asset in assets:
        raw_val = (asset.canonical_value or "").strip()
        if not raw_val:
            continue
        meta: dict[str, Any] = asset.meta if isinstance(asset.meta, dict) else {}
        source_tool = str(meta.get("source_tool") or "asset_inventory")
        asset_tools = set(sources_by_asset.get(asset.id, set()))
        if source_tool and source_tool != "asset_inventory":
            asset_tools.add(source_tool.strip().lower())
        primary_tool = sorted(asset_tools)[0] if asset_tools else source_tool
        prov = Provenance(
            job_id=f"asset-{asset.id}",
            project_id=proj.id,
            scope_snapshot_id=f"project-{proj.id}",
            tool_key=primary_tool,
            plugin_version="1.0.0",
        )
        if "://" in raw_val or asset.asset_type in ("url", "endpoint"):
            url = raw_val if "://" in raw_val else f"https://{raw_val}"
            _, host, port, path, _ = normalize_url_parts(url)
            method = str(meta.get("method") or "GET").upper()
            bus.ingest_canonical_record(
                {
                    "schema_version": SCHEMA_VERSION,
                    "entity_type": "endpoint",
                    "url": url,
                    "method": method,
                },
                prov,
            )
            if host:
                ep_key = f"endpoint:{host}:{port}:{method}:{path}"
                for tk in asset_tools:
                    _record_tool_coverage(bus, host, tk, endpoint_key=ep_key)
        else:
            _, host, _, _, _ = normalize_url_parts(raw_val)
            if host:
                asset_key = f"asset:{host}"
                asset_ent = bus.assets.setdefault(
                    asset_key,
                    AssetEntity(canonical_dedup_key=asset_key, host=host),
                )
                asset_ent.sources.add(primary_tool)
                for tk in asset_tools:
                    asset_ent.sources.add(tk)
                    _record_tool_coverage(bus, host, tk)

    jobs = db.query(Job).filter(Job.project_id == proj.id).all()
    for job in jobs:
        if job.status not in COMPLETED_JOB_STATUSES:
            continue
        targets = job.targets_json if isinstance(job.targets_json, list) else []
        for target in targets:
            t_str = str(target).strip()
            if not t_str:
                continue
            _, host, port, path, _ = normalize_url_parts(t_str)
            if not host:
                continue
            asset_key = f"asset:{host}"
            bus.assets.setdefault(
                asset_key,
                AssetEntity(canonical_dedup_key=asset_key, host=host),
            ).sources.add(job.tool_key)
            bus.tool_runs_by_asset.setdefault(host, set()).add(job.tool_key)
            ep_key = f"endpoint:{host}:{port}:GET:{path}" if "://" in t_str else None
            _record_tool_coverage(bus, host, job.tool_key, endpoint_key=ep_key)

    evidences = (
        db.query(Evidence)
        .filter(Evidence.project_id == proj.id, Evidence.finding_id.isnot(None))
        .all()
    )
    evidences_by_finding: dict[str, list[Evidence]] = {}
    for ev in evidences:
        if ev.finding_id:
            evidences_by_finding.setdefault(ev.finding_id, []).append(ev)

    findings = db.query(Finding).filter(Finding.project_id == proj.id).all()
    for finding in findings:
        url = _normalize_finding_url(finding)
        if not url:
            continue
        prov = Provenance(
            job_id=f"finding-{finding.id}",
            project_id=proj.id,
            scope_snapshot_id=f"project-{proj.id}",
            tool_key="finding_store",
            plugin_version="1.0.0",
        )
        linked_ev = evidences_by_finding.get(finding.id, [])
        raw_ev_payload = None
        if linked_ev:
            raw_ev_payload = "; ".join(
                f"{ev.id}:{ev.storage_key}:{ev.filename}" for ev in linked_ev
            )

        before_keys = set(bus.findings.keys())
        rec: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "entity_type": "finding",
            "url": url,
            "category": (finding.cwe or "general").lower(),
            "title": finding.title,
            "severity": (finding.severity or "medium").lower(),
            "confidence_state": "observed",
        }
        if raw_ev_payload:
            rec["raw_evidence"] = raw_ev_payload

        bus.ingest_canonical_record(rec, prov)
        added_keys = set(bus.findings.keys()) - before_keys
        if (finding.status or "").strip().lower() in VERIFIED_FINDING_STATUSES:
            for fk in added_keys:
                if bus.findings[fk].evidence_ids:
                    bus.promote_finding_verified(fk, reviewer_id=f"analyst:{finding.status.lower()}")

    unprobed_assets = sorted(
        asset_key
        for asset_key, asset in bus.assets.items()
        if "http_probe" not in bus.capability_runs_by_asset.get(asset.host, set())
    )
    return bus, unprobed_assets
