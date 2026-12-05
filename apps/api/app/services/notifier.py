from __future__ import annotations
from urllib.parse import urlparse

import json
import os
import urllib.request
from typing import Any, Iterable

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def should_notify(
    new_findings: Iterable[dict[str, Any]],
    assets_added: int,
    min_severity: str = "high",
    notify_on_new_assets: bool = False,
) -> tuple[bool, list[dict[str, Any]]]:
    min_rank = SEVERITY_RANK.get((min_severity or "high").strip().lower(), 3)
    matched = [
        f
        for f in new_findings
        if SEVERITY_RANK.get(str(f.get("severity", "info")).strip().lower(), 0) >= min_rank
    ]
    if matched:
        return True, matched
    if notify_on_new_assets and assets_added > 0:
        return True, []
    return False, []


def build_webhook_payload(
    webhook_url: str,
    project_name: str,
    tool_key: str,
    job_id: str,
    status: str,
    assets_added: int,
    findings_added: int,
    highlighted_findings: list[dict[str, Any]],
) -> dict[str, Any]:
    lines = [
        f"**[POLEAXE Alert]** Project: `{project_name}` | Tool: `{tool_key}` | Status: `{status}`",
        f"Job: `{job_id[:8]}` | New Assets: `+{assets_added}` | New Findings: `+{findings_added}`",
    ]
    for f in highlighted_findings[:5]:
        sev = str(f.get("severity", "info")).upper()
        title = str(f.get("title", "Untitled Finding"))[:100]
        target = str(f.get("endpoint") or f.get("affected_asset") or "-")[:120]
        lines.append(f"- **[{sev}]** {title} (`{target}`)")
    if len(highlighted_findings) > 5:
        lines.append(f"- _...and {len(highlighted_findings) - 5} more high-priority findings_")

    summary_text = "\n".join(lines)
    parsed = urlparse(webhook_url or "")
    host = (parsed.hostname or "").lower()

    if host in {"discord.com", "discordapp.com"} and parsed.path.startswith("/api/webhooks/"):
        return {"content": summary_text[:1900]}
    if host == "hooks.slack.com":
        return {"text": summary_text.replace("**", "*")}
    return {
        "event": "poleaxe.job.alert",
        "project": project_name,
        "tool": tool_key,
        "job_id": job_id,
        "status": status,
        "assets_added": assets_added,
        "findings_added": findings_added,
        "highlighted_findings": highlighted_findings[:10],
        "text": summary_text,
    }


def send_job_alert(
    project_name: str,
    tool_key: str,
    job_id: str,
    status: str,
    assets_added: int,
    findings_added: int,
    new_findings: list[dict[str, Any]],
) -> bool:
    webhook_url = os.environ.get("ALERT_WEBHOOK_URL", "").strip()
    if not webhook_url:
        return False

    min_severity = os.environ.get("ALERT_MIN_SEVERITY", "high").strip().lower()
    notify_assets = os.environ.get("ALERT_ON_NEW_ASSETS", "false").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )

    fire, matched = should_notify(
        new_findings=new_findings,
        assets_added=assets_added,
        min_severity=min_severity,
        notify_on_new_assets=notify_assets,
    )
    if not fire:
        return False

    payload = build_webhook_payload(
        webhook_url=webhook_url,
        project_name=project_name,
        tool_key=tool_key,
        job_id=job_id,
        status=status,
        assets_added=assets_added,
        findings_added=findings_added,
        highlighted_findings=matched,
    )
    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "POLEAXE-Notifier/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            return resp.status < 400
    except Exception:
        return False
