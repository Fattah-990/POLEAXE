"""
Report Generation Service (v1.0.2 Hardened)
Exports structured, evidence-linked pentest reports in PDF, HTML, Markdown, JSON, and CSV.
- Neutralizes CSV formula injection (F-11)
- Embeds official POLEAXE brand emblem in PDF & HTML executive headers
"""
from __future__ import annotations
import base64
import csv
import html
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Image as RLImage, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

import shlex
from app.models.models import Evidence, Finding, Project, ScopeEntry
from packages.tool_adapters.base import redact_sensitive

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
BRAND_LOGO_PATH = Path(__file__).resolve().parent.parent / "assets" / "brand" / "logo-light-512.png"


def csv_safe_cell(value: object) -> str:
    """Neutralize spreadsheet formula injection (F-11) on CSV export cells."""
    text = "" if value is None else str(value)
    stripped = text.lstrip(" ")
    if stripped and stripped[0] in CSV_FORMULA_PREFIXES:
        return "'" + text
    if text and text[0] in CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def _load_logo_b64() -> Optional[str]:
    try:
        if BRAND_LOGO_PATH.is_file():
            return base64.b64encode(BRAND_LOGO_PATH.read_bytes()).decode("ascii")
    except Exception:
        pass
    return None


def _sorted_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity.lower(), 5), f.created_at))


def _finding_curl_poc(f: Finding) -> Optional[str]:
    ep = (f.endpoint or "").strip()
    asset = (f.affected_asset or "").strip()
    target_url = ""
    if ep.startswith(("http://", "https://")):
        target_url = ep
    elif ep.startswith("/") and asset:
        base = asset if asset.startswith(("http://", "https://")) else f"https://{asset}"
        target_url = f"{base.rstrip('/')}{ep}"
    elif asset.startswith(("http://", "https://")):
        target_url = asset
    if not target_url:
        return None
    safe_url = redact_sensitive(target_url)
    return f"curl -i -sS -X GET {shlex.quote(safe_url)}"


def build_report_bytes(
    project: Project,
    scopes: List[ScopeEntry],
    findings: List[Finding],
    evidence_list: List[Evidence],
    title: str,
    report_type: str,
    version: str,
    fmt: str,
    executive_summary: str,
    methodology_notes: str,
) -> Tuple[bytes, str]:
    fmt = fmt.lower().strip()
    ordered = _sorted_findings(findings)
    ev_by_finding = {}
    for e in evidence_list:
        if e.finding_id:
            ev_by_finding.setdefault(e.finding_id, []).append(e)

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    sev_counts = {k: 0 for k in ["critical", "high", "medium", "low", "info"]}
    for f in ordered:
        k = f.severity.lower()
        sev_counts[k] = sev_counts.get(k, 0) + 1

    if fmt == "json":
        payload = {
            "report_title": title,
            "report_type": report_type,
            "version": version,
            "generated_at_utc": now_str,
            "project": {
                "id": project.id,
                "name": project.name,
                "organization": project.target_organization,
                "assessment_type": project.assessment_type,
                "authorization_ref": project.authorization_ref,
                "rules_of_engagement": project.rules_of_engagement,
            },
            "executive_summary": executive_summary,
            "methodology": methodology_notes,
            "severity_summary": sev_counts,
            "scope": [
                {"type": s.entry_type, "value": s.value, "inclusion": s.is_inclusion, "notes": s.notes}
                for s in scopes
            ],
            "findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "status": f.status,
                    "affected_asset": f.affected_asset,
                    "endpoint": redact_sensitive(f.endpoint),
                    "cve": f.cve,
                    "cwe": f.cwe,
                    "description": f.description,
                    "impact": f.impact,
                    "reproduction_steps": f.reproduction_steps,
                    "remediation": f.remediation,
                    "evidence": [
                        {"title": e.title, "filename": e.filename, "sha256": e.sha256, "redaction_state": e.redaction_state}
                        for e in ev_by_finding.get(f.id, [])
                    ],
                }
                for f in ordered
            ],
            "disclaimer": "Generated by POLEAXE Unified Offensive Security Workbench (v1.0.7). Findings reflect point-in-time authorized assessment.",
        }
        return json.dumps(payload, indent=2).encode("utf-8"), "application/json"

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["ID", "Title", "Severity", "Confidence", "Status", "Affected Asset", "Endpoint", "CVE", "CWE", "Evidence SHA-256"])
        for f in ordered:
            hashes = "; ".join(e.sha256 for e in ev_by_finding.get(f.id, []))
            row = [f.id, f.title, f.severity, f.confidence, f.status, f.affected_asset, redact_sensitive(f.endpoint), f.cve or "", f.cwe or "", hashes]
            writer.writerow([csv_safe_cell(cell) for cell in row])
        return buf.getvalue().encode("utf-8"), "text/csv"

    if fmt == "md":
        if any(k in (report_type or "").lower() for k in ("bounty", "hackerone", "bugcrowd", "intigriti", "triage")):
            bounty_lines = [
                f"# {title}",
                "",
                f"> **Program / Project:** {project.name} ({project.target_organization})",
                f"> **Submission Format:** {report_type} | **Version:** {version} | **Generated:** {now_str}",
                f"> **Authorization / Scope Ref:** {project.authorization_ref or 'Authorized Bug Bounty Program'}",
                f"> **Severity Summary:** Critical: {sev_counts['critical']} | High: {sev_counts['high']} | Medium: {sev_counts['medium']} | Low: {sev_counts['low']} | Info: {sev_counts['info']}",
                "",
            ]
            if executive_summary:
                bounty_lines.extend(["## Executive Context", executive_summary.strip(), ""])

            if not ordered:
                bounty_lines.append("_No findings selected for this submission._\n")
            else:
                for idx, f in enumerate(ordered, 1):
                    bounty_lines.extend([
                        "---",
                        "",
                        f"## {idx}. [{f.severity.upper()}] {f.title}",
                        "",
                        "### Summary",
                        f.description.strip() if f.description else "Security vulnerability identified within authorized program scope.",
                        "",
                        "### Asset & Vulnerability Metadata",
                        "| Field | Value |",
                        "|---|---|",
                        f"| **Affected Asset** | `{f.affected_asset or '-'}` |",
                        f"| **Vulnerable Endpoint** | `{redact_sensitive(f.endpoint) or '-'}` |",
                        f"| **Severity** | **{f.severity.upper()}** |",
                        f"| **Weakness (CWE / CVE)** | `{f.cwe or '-'}` / `{f.cve or '-'}` |",
                        f"| **Validation Status** | `{f.status}` (Confidence: `{f.confidence}`) |",
                        "",
                        "### Steps To Reproduce",
                        (f.reproduction_steps or "1. Navigate to the affected endpoint above.\n2. Observe the behavior documented in Supporting Material.").strip(),
                        "",
                    ])
                    curl_poc = _finding_curl_poc(f)
                    if curl_poc:
                        bounty_lines.extend([
                            "### Quick Verification (Sanitized cURL)",
                            "```bash",
                            curl_poc,
                            "```",
                            "",
                        ])
                    bounty_lines.extend([
                        "### Impact",
                        (f.impact or "Allows an attacker to exploit the weakness described above against the affected asset.").strip(),
                        "",
                        "### Supporting Material / Proof of Concept",
                    ])
                    evs = ev_by_finding.get(f.id, [])
                    if evs:
                        for e in evs:
                            bounty_lines.append(
                                f"- `{e.filename}` (`{e.evidence_type}`, redaction: `{e.redaction_state}`) — SHA-256: `{e.sha256}`"
                            )
                    else:
                        bounty_lines.append("- _Attach captured HTTP request/response or screenshots from POLEAXE Evidence Manager._")
                    bounty_lines.extend([
                        "",
                        "### Recommended Remediation",
                        (f.remediation or "Apply least-privilege validation and secure configuration controls on the affected component.").strip(),
                        "",
                    ])

            bounty_lines.extend([
                "---",
                "",
                "## Authorized Scope Reference",
                "| Rule | Type | Target |",
                "|---|---|---|",
            ])
            for s in scopes:
                bounty_lines.append(f"| {'IN SCOPE' if s.is_inclusion else 'OUT OF SCOPE'} | `{s.entry_type}` | `{s.value}` |")
            bounty_lines.extend([
                "",
                "---",
                "*Prepared with POLEAXE Workbench — Fail-Closed Scope & Evidence-Verified Workflow.*",
            ])
            return "\n".join(bounty_lines).encode("utf-8"), "text/markdown"

        lines = [
            f"# {title}",
            f"**Report Type:** {report_type} | **Version:** {version} | **Generated:** {now_str}",
            f"**Project:** {project.name} ({project.target_organization})",
            f"**Authorization Reference:** {project.authorization_ref or 'N/A'}",
            "",
            "## 1. Executive Summary",
            executive_summary or "This assessment evaluated the authorized scope to identify and validate security exposures.",
            "",
            "### Finding Severity Breakdown",
            f"- Critical: {sev_counts['critical']}",
            f"- High: {sev_counts['high']}",
            f"- Medium: {sev_counts['medium']}",
            f"- Low: {sev_counts['low']}",
            f"- Informational: {sev_counts['info']}",
            "",
            "## 2. Scope & Rules of Engagement",
            project.rules_of_engagement or "Standard authorized assessment rules apply.",
            "",
            "| Rule | Type | Value | Notes |",
            "|---|---|---|---|",
        ]
        for s in scopes:
            lines.append(f"| {'INCLUDE' if s.is_inclusion else 'EXCLUDE'} | {s.entry_type} | `{s.value}` | {s.notes} |")
        lines.extend([
            "",
            "## 3. Methodology",
            methodology_notes or "Structured assessment aligned with OWASP WSTG & NIST SP 800-115 using POLEAXE controlled adapters.",
            "",
            "## 4. Technical Findings",
        ])
        for idx, f in enumerate(ordered, 1):
            lines.extend([
                f"### 4.{idx} [{f.severity.upper()}] {f.title}",
                f"- **Confidence:** {f.confidence} | **Status:** {f.status}",
                f"- **Affected Asset:** `{f.affected_asset}` | **Endpoint:** `{redact_sensitive(f.endpoint)}`",
                f"- **CVE / CWE:** {f.cve or '-'} / {f.cwe or '-'}",
                f"\n**Description**\n{f.description}\n",
                f"**Impact**\n{f.impact}\n",
                f"**Reproduction Steps**\n{f.reproduction_steps or 'See attached evidence.'}\n",
                f"**Remediation**\n{f.remediation}\n",
            ])
            curl_poc = _finding_curl_poc(f)
            if curl_poc:
                lines.extend(["**Quick Verification (Sanitized cURL)**", "```bash", curl_poc, "```", ""])
            evs = ev_by_finding.get(f.id, [])
            if evs:
                lines.append("**Linked Evidence (Integrity Verified)**")
                for e in evs:
                    lines.append(f"- `{e.filename}` ({e.evidence_type}, {e.redaction_state}) — SHA-256: `{e.sha256}`")
                lines.append("")
        lines.append("---\n*Disclaimer: Point-in-time security assessment generated by POLEAXE Workbench.*")
        return "\n".join(lines).encode("utf-8"), "text/markdown"

    if fmt == "html":
        e = html.escape
        logo_b64 = _load_logo_b64()
        logo_html = (
            f'<img src="data:image/png;base64,{logo_b64}" alt="POLEAXE Emblem" style="width:80px;height:80px;object-fit:contain;" />'
            if logo_b64
            else ""
        )
        rows_scope = "".join(
            f"<tr><td><span class='badge {'inc' if s.is_inclusion else 'exc'}'>{'INCLUDE' if s.is_inclusion else 'EXCLUDE'}</span></td>"
            f"<td>{e(s.entry_type)}</td><td><code>{e(s.value)}</code></td><td>{e(s.notes)}</td></tr>"
            for s in scopes
        )
        finding_blocks = []
        for idx, f in enumerate(ordered, 1):
            ev_html = "".join(
                f"<li><strong>{e(ev.title)}</strong> (<code>{e(ev.filename)}</code>, {e(ev.redaction_state)}) — SHA-256: <code>{e(ev.sha256)}</code></li>"
                for ev in ev_by_finding.get(f.id, [])
            )
            finding_blocks.append(f"""
            <div class="finding-card">
              <div class="finding-header">
                <h3>4.{idx} {e(f.title)}</h3>
                <div>
                  <span class="sev sev-{e(f.severity.lower())}">{e(f.severity.upper())}</span>
                  <span class="pill">Confidence: {e(f.confidence)}</span>
                  <span class="pill">Status: {e(f.status)}</span>
                </div>
              </div>
              <p class="meta"><strong>Asset:</strong> <code>{e(f.affected_asset)}</code> &nbsp;|&nbsp; <strong>Endpoint:</strong> <code>{e(redact_sensitive(f.endpoint))}</code> &nbsp;|&nbsp; <strong>CVE/CWE:</strong> {e(f.cve or '-')} / {e(f.cwe or '-')}</p>
              <h4>Description</h4><p>{e(f.description)}</p>
              <h4>Impact</h4><p>{e(f.impact)}</p>
              <h4>Reproduction</h4><pre>{e(f.reproduction_steps or 'See linked evidence artifacts.')}</pre>
              {f"<h4>Quick Verification (Sanitized cURL)</h4><pre>{e(_finding_curl_poc(f) or '')}</pre>" if _finding_curl_poc(f) else ""}
              <h4>Remediation</h4><p>{e(f.remediation)}</p>
              {f"<h4>Linked Evidence</h4><ul>{ev_html}</ul>" if ev_html else ""}
            </div>
            """)

        doc_html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{e(title)}</title>
<style>
  body {{ font-family: Inter, -apple-system, sans-serif; background:#F8FAFC; color:#0F172A; margin:0; padding:32px; line-height:1.6; }}
  .container {{ max-width:960px; margin:0 auto; background:#FFFFFF; border:1px solid #CBD5E1; border-top:5px solid #EA580C; border-radius:12px; padding:36px; }}
  .brand-header {{ display:flex; align-items:center; justify-content:space-between; gap:20px; border-bottom:2px solid #E2E8F0; padding-bottom:18px; margin-bottom:20px; }}
  .brand-kicker {{ font-size:11px; font-weight:700; letter-spacing:1.4px; text-transform:uppercase; color:#EA580C; }}
  h1,h2,h3,h4 {{ color:#0F172A; }} h1 {{ margin:4px 0 8px; font-size:26px; }}
  h2 {{ margin-top:30px; color:#0F172A; border-bottom:1px solid #CBD5E1; padding-bottom:6px; border-left:4px solid #EA580C; padding-left:10px; }}
  code, pre {{ font-family: 'JetBrains Mono', monospace; background:#F1F5F9; padding:2px 6px; border-radius:4px; color:#0F172A; }}
  pre {{ padding:12px; overflow-x:auto; white-space:pre-wrap; border:1px solid #CBD5E1; }}
  table {{ width:100%; border-collapse:collapse; margin:16px 0; }}
  th,td {{ border:1px solid #CBD5E1; padding:10px; text-align:left; font-size:13.5px; }}
  th {{ background:#FFF7ED; color:#0F172A; }}
  .stats {{ display:grid; grid-template-columns:repeat(5,1fr); gap:12px; margin:16px 0; }}
  .stat {{ background:#F8FAFC; border:1px solid #CBD5E1; border-radius:8px; padding:14px; text-align:center; }}
  .stat .num {{ font-size:24px; font-weight:700; }}
  .finding-card {{ background:#F8FAFC; border:1px solid #CBD5E1; border-radius:10px; padding:20px; margin:18px 0; }}
  .finding-header {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; }}
  .sev {{ padding:4px 10px; border-radius:6px; font-weight:700; font-size:12px; }}
  .sev-critical {{ background:#FEE2E2; color:#991B1B; }} .sev-high {{ background:#FFEDD5; color:#9A3412; }}
  .sev-medium {{ background:#FEF3C7; color:#92400E; }} .sev-low {{ background:#DBEAFE; color:#1E40AF; }}
  .sev-info {{ background:#EDE9FE; color:#5B21B6; }}
  .pill {{ background:#FFFFFF; border:1px solid #CBD5E1; padding:3px 8px; border-radius:6px; font-size:12px; color:#475569; }}
  .badge.inc {{ color:#047857; font-weight:700; }} .badge.exc {{ color:#B91C1C; font-weight:700; }}
  .meta {{ color:#475569; font-size:13px; }}
  footer {{ margin-top:36px; border-top:1px solid #CBD5E1; padding-top:16px; font-size:12px; color:#64748B; }}
</style></head><body><div class="container">
  <div class="brand-header">
    <div>
      <div class="brand-kicker">POLEAXE Unified Offensive Security Workbench</div>
      <h1>{e(title)}</h1>
      <p class="meta"><strong>Type:</strong> {e(report_type)} &nbsp;|&nbsp; <strong>Version:</strong> {e(version)} &nbsp;|&nbsp; <strong>Generated:</strong> {now_str}<br>
      <strong>Project:</strong> {e(project.name)} ({e(project.target_organization)}) &nbsp;|&nbsp; <strong>Authorization Ref:</strong> {e(project.authorization_ref or 'N/A')}</p>
    </div>
    {logo_html}
  </div>
  <h2>1. Executive Summary</h2>
  <p>{e(executive_summary or 'Authorized security assessment report compiled from POLEAXE Workbench.')}</p>
  <div class="stats">
    <div class="stat"><div class="num" style="color:#DC2626">{sev_counts['critical']}</div><div>Critical</div></div>
    <div class="stat"><div class="num" style="color:#EA580C">{sev_counts['high']}</div><div>High</div></div>
    <div class="stat"><div class="num" style="color:#D97706">{sev_counts['medium']}</div><div>Medium</div></div>
    <div class="stat"><div class="num" style="color:#0284C7">{sev_counts['low']}</div><div>Low</div></div>
    <div class="stat"><div class="num" style="color:#7C3AED">{sev_counts['info']}</div><div>Info</div></div>
  </div>
  <h2>2. Authorized Scope &amp; Exclusions</h2>
  <table><thead><tr><th>Policy</th><th>Type</th><th>Value</th><th>Notes</th></tr></thead><tbody>{rows_scope or '<tr><td colspan="4">No scope rules recorded.</td></tr>'}</tbody></table>
  <h2>3. Methodology &amp; Rules of Engagement</h2>
  <p>{e(methodology_notes or 'Aligned with OWASP WSTG & NIST SP 800-115. All active executions enforced by fail-closed Scope Engine.')}</p>
  <p>{e(project.rules_of_engagement or '')}</p>
  <h2>4. Technical Findings ({len(ordered)})</h2>
  {''.join(finding_blocks) or '<p>No findings included in this report.</p>'}
  <footer>POLEAXE Unified Offensive Security Workbench (v1.0.7) &mdash; Point-in-time authorized assessment report.</footer>
</div></body></html>"""
        return doc_html.encode("utf-8"), "text/html"

    # Default: PDF generation using ReportLab with Official POLEAXE Emblem
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=1.8*cm, rightMargin=1.8*cm, topMargin=1.6*cm, bottomMargin=1.8*cm)
    styles = getSampleStyleSheet()
    kicker_style = ParagraphStyle("PKicker", parent=styles["Normal"], textColor=colors.HexColor("#EA580C"), fontSize=8.5, fontName="Helvetica-Bold", spaceAfter=2)
    title_style = ParagraphStyle("PTitle", parent=styles["Title"], alignment=0, textColor=colors.HexColor("#0F172A"), fontSize=18, leading=22, spaceAfter=6)
    h2_style = ParagraphStyle("PH2", parent=styles["Heading2"], textColor=colors.HexColor("#0F172A"), spaceBefore=14, spaceAfter=6)
    h3_style = ParagraphStyle("PH3", parent=styles["Heading3"], textColor=colors.HexColor("#1E293B"), spaceBefore=10, spaceAfter=4)
    body_style = ParagraphStyle("PBody", parent=styles["BodyText"], fontSize=9.5, leading=14)
    mono_style = ParagraphStyle("PMono", parent=styles["Code"], fontSize=8, leading=11, backColor=colors.HexColor("#F1F5F9"))

    header_text = [
        Paragraph("POLEAXE UNIFIED OFFENSIVE SECURITY WORKBENCH", kicker_style),
        Paragraph(html.escape(title), title_style),
        Paragraph(
            f"<b>Report Type:</b> {html.escape(report_type)} | <b>Version:</b> {html.escape(version)} | <b>Generated:</b> {now_str}<br/>"
            f"<b>Project:</b> {html.escape(project.name)} ({html.escape(project.target_organization)}) | <b>Auth Ref:</b> {html.escape(project.authorization_ref or 'N/A')}",
            body_style,
        ),
    ]

    story = []
    if BRAND_LOGO_PATH.is_file():
        emblem = RLImage(str(BRAND_LOGO_PATH), width=2.4*cm, height=2.4*cm)
        hdr_tbl = Table([[header_text, emblem]], colWidths=[14.4*cm, 2.8*cm])
        hdr_tbl.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("ALIGN", (1, 0), (1, 0), "RIGHT"),
            ("LINEBELOW", (0, 0), (-1, 0), 1.5, colors.HexColor("#EA580C")),
            ("BOTTOMPADDING", (0, 0), (-1, 0), 10),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ]))
        story.append(hdr_tbl)
    else:
        story.extend(header_text)

    story.extend([
        Spacer(1, 10),
        Paragraph("1. Executive Summary", h2_style),
        Paragraph(html.escape(executive_summary or "This report documents the scope, methodology, validated findings, and remediation recommendations from the authorized security assessment."), body_style),
        Spacer(1, 8),
    ])

    summary_table = Table(
        [["Critical", "High", "Medium", "Low", "Info", "Total"],
         [sev_counts["critical"], sev_counts["high"], sev_counts["medium"], sev_counts["low"], sev_counts["info"], len(ordered)]],
        colWidths=[2.8*cm]*6,
    )
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#F8FAFC")]),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    story.extend([summary_table, Spacer(1, 10), Paragraph("2. Authorized Scope & Exclusions", h2_style)])

    cell_style = ParagraphStyle("PCell", parent=styles["BodyText"], fontSize=8.0, leading=10.5, wordWrap="CJK")
    scope_rows = [["Policy", "Type", "Value", "Notes"]]
    for s in scopes:
        scope_rows.append([
            "INCLUDE" if s.is_inclusion else "EXCLUDE",
            html.escape(str(s.entry_type)),
            Paragraph(html.escape(str(s.value)), cell_style),
            Paragraph(html.escape(str(s.notes or "")[:200]), cell_style),
        ])
    if len(scope_rows) == 1:
        scope_rows.append(["-", "-", "No scope entries recorded", "-"])
    st = Table(scope_rows, colWidths=[2.4*cm, 2.6*cm, 6.8*cm, 5.4*cm])
    st.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.extend([
        st,
        Spacer(1, 8),
        Paragraph("3. Methodology & Rules of Engagement", h2_style),
        Paragraph(html.escape(methodology_notes or "Assessment conducted via POLEAXE controlled adapters aligned with OWASP WSTG & NIST SP 800-115."), body_style),
        Spacer(1, 8),
        Paragraph(f"4. Technical Findings ({len(ordered)})", h2_style),
    ])

    for idx, f in enumerate(ordered, 1):
        story.append(Paragraph(f"4.{idx} [{html.escape(f.severity.upper())}] {html.escape(f.title)}", h3_style))
        story.append(Paragraph(
            f"<b>Confidence:</b> {html.escape(f.confidence)} | <b>Status:</b> {html.escape(f.status)} | "
            f"<b>Asset:</b> {html.escape(f.affected_asset)} | <b>CVE/CWE:</b> {html.escape(f.cve or '-')} / {html.escape(f.cwe or '-')}",
            body_style,
        ))
        if f.endpoint:
            story.append(Paragraph(f"<b>Endpoint:</b> {html.escape(redact_sensitive(f.endpoint))}", body_style))
        story.append(Paragraph(f"<b>Description:</b> {html.escape(f.description)}", body_style))
        if f.impact:
            story.append(Paragraph(f"<b>Impact:</b> {html.escape(f.impact)}", body_style))
        if f.reproduction_steps:
            story.append(Paragraph(f"<b>Reproduction:</b> {html.escape(f.reproduction_steps)}", mono_style))
        curl_poc = _finding_curl_poc(f)
        if curl_poc:
            story.append(Paragraph(f"<b>Sanitized cURL:</b> {html.escape(curl_poc)}", mono_style))
        story.append(Paragraph(f"<b>Remediation:</b> {html.escape(f.remediation)}", body_style))
        evs = ev_by_finding.get(f.id, [])
        if evs:
            ev_lines = "<br/>".join(f"&bull; {html.escape(ev.filename)} ({html.escape(ev.redaction_state)}) SHA-256: {ev.sha256[:24]}..." for ev in evs)
            story.append(Paragraph(f"<b>Evidence:</b><br/>{ev_lines}", body_style))
        story.append(Spacer(1, 8))

    story.append(Spacer(1, 14))
    story.append(Paragraph("<i>Disclaimer: Generated by POLEAXE Unified Offensive Security Workbench (v1.0.7). Represents a point-in-time authorized assessment.</i>", body_style))
    doc.build(story)
    return buf.getvalue(), "application/pdf"
