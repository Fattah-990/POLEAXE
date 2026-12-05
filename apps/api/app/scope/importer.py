from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from dataclasses import dataclass
from typing import Any


WEB_ASSET_TYPES = {"URL", "WILDCARD"}
THIRD_PARTY_SAAS_SUFFIXES = (".service-now.com", ".zendesk.com", ".salesforce.com", ".myshopify.com")
RESTRICTED_PUBLIC_PLATFORMS = {"github.com", "gitlab.com", "bitbucket.org"}


@dataclass(frozen=True)
class NormalizedScopeItem:
    identifier: str
    asset_type: str
    category: str
    eligible_for_bounty: bool
    eligible_for_submission: bool
    max_severity: str
    host_regexes: tuple[str, ...] = ()
    instruction: str = ""
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScopeSnapshot:
    snapshot_id: str
    program_name: str
    items: tuple[NormalizedScopeItem, ...]
    include_host_regexes: tuple[str, ...]
    exclude_host_regexes: tuple[str, ...]
    stats: dict[str, int]


@dataclass(frozen=True)
class ScopeDiff:
    from_snapshot_id: str
    to_snapshot_id: str
    added: tuple[str, ...]
    removed: tuple[str, ...]
    status_changed: tuple[str, ...]


def _expand_domain_pattern(raw_identifier: str) -> list[str]:
    cleaned = raw_identifier.strip().lower()
    cleaned = re.sub(r"^https?://", "", cleaned)
    cleaned = cleaned.split("/", 1)[0].split(":", 1)[0].strip()

    if not cleaned:
        return []

    open_idx = cleaned.find("{")
    close_idx = cleaned.find("}", open_idx + 1) if open_idx != -1 else -1
    if open_idx != -1 and close_idx > open_idx + 1:
        options = [opt.strip() for opt in cleaned[open_idx + 1 : close_idx].split(",") if opt.strip()]
        if options:
            prefix = cleaned[:open_idx]
            suffix = cleaned[close_idx + 1 :]
            expanded: list[str] = []
            for opt in options:
                expanded.extend(_expand_domain_pattern(prefix + opt + suffix))
            return expanded

    if "," in cleaned:
        parts = [p.strip() for p in cleaned.split(",") if p.strip()]
        first = parts[0]
        base_prefix = ""
        if first.startswith("*.") and len(first.split(".")) >= 3:
            labels = first.split(".")
            base_prefix = f"{labels[0]}.{labels[1]}"
        elif not first.startswith("*.") and len(first.split(".")) >= 2:
            base_prefix = first.split(".")[0]
        out: list[str] = []
        for idx, p in enumerate(parts):
            if idx == 0:
                out.extend(_expand_domain_pattern(p))
            elif p.startswith(".") and base_prefix:
                out.extend(_expand_domain_pattern(f"{base_prefix}{p}"))
            elif not p.startswith("*.") and base_prefix and not p.startswith(base_prefix.lstrip("*.") + "."):
                out.extend(_expand_domain_pattern(f"{base_prefix}.{p}"))
            else:
                out.extend(_expand_domain_pattern(p))
        return out

    if cleaned.startswith("*") and not cleaned.startswith("*.") and len(cleaned) > 2:
        cleaned = "*." + cleaned[1:]

    return [cleaned]


def domain_pattern_to_regex(pattern: str) -> str | None:
    if pattern in ("*.", "*", "."):
        return None
    if pattern.startswith("*.") and pattern.endswith(".*") and len(pattern) > 4:
        core = re.escape(pattern[2:-2])
        return rf"^(?:[a-z0-9-]+\.)*{core}\.[a-z0-9.-]+$"
    if pattern.startswith("*."):
        base = re.escape(pattern[2:])
        return rf"^(?:[a-z0-9-]+\.)+{base}$"
    if pattern.endswith(".*") and len(pattern) > 2:
        core = re.escape(pattern[:-2])
        return rf"^{core}\.[a-z0-9.-]+$"
    return rf"^{re.escape(pattern)}$"


def _parse_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    s = str(val or "").strip().lower()
    if s in ("true", "1", "yes"):
        return True
    if s in ("false", "0", "no"):
        return False
    return default


class ScopeImporter:
    def import_hackerone(
        self,
        program_name: str,
        csv_text: str,
        proxy_json_text: str | None = None,
    ) -> ScopeSnapshot:
        reader = csv.DictReader(io.StringIO(csv_text))
        items: list[NormalizedScopeItem] = []
        include_regexes: set[str] = set()
        exclude_regexes: set[str] = set()

        for row in reader:
            raw_id = (row.get("identifier") or "").strip()
            if not raw_id:
                continue
            asset_type = (row.get("asset_type") or "OTHER").strip().upper()
            bounty = _parse_bool(row.get("eligible_for_bounty"), False)
            sub_ok = _parse_bool(row.get("eligible_for_submission"), True)
            severity = (row.get("max_severity") or "none").strip().lower()
            instruction = (row.get("instruction") or "").strip()

            warnings: list[str] = []
            if any(k in instruction.lower() for k in ("partial", "only for", "specifically looking for")):
                warnings.append("partial_scope_instruction_review_required")

            if not sub_ok:
                expanded = _expand_domain_pattern(raw_id)
                regexes = tuple(r for p in expanded if (r := domain_pattern_to_regex(p)))
                exclude_regexes.update(regexes)
                items.append(
                    NormalizedScopeItem(
                        identifier=raw_id,
                        asset_type=asset_type,
                        category="hard_exclude",
                        eligible_for_bounty=bounty,
                        eligible_for_submission=False,
                        max_severity=severity,
                        host_regexes=regexes,
                        instruction=instruction,
                        warnings=tuple(warnings),
                    )
                )
                continue

            if raw_id.strip() in ("*.", "*"):
                warnings.append("bare_wildcard_blocked_manual_seed_required")
                items.append(
                    NormalizedScopeItem(
                        identifier=raw_id,
                        asset_type=asset_type,
                        category="manual_seed_required",
                        eligible_for_bounty=bounty,
                        eligible_for_submission=True,
                        max_severity=severity,
                        host_regexes=(),
                        instruction=instruction,
                        warnings=tuple(warnings),
                    )
                )
                continue

            expanded = _expand_domain_pattern(raw_id)
            looks_like_domain = (
                asset_type in WEB_ASSET_TYPES
                or (
                    asset_type == "OTHER"
                    and any("." in p and " " not in p and not p.startswith("com.") for p in expanded)
                )
            )

            if not looks_like_domain:
                items.append(
                    NormalizedScopeItem(
                        identifier=raw_id,
                        asset_type=asset_type,
                        category="non_web_asset",
                        eligible_for_bounty=bounty,
                        eligible_for_submission=True,
                        max_severity=severity,
                        host_regexes=(),
                        instruction=instruction,
                        warnings=tuple(warnings),
                    )
                )
                continue

            if any(p in RESTRICTED_PUBLIC_PLATFORMS for p in expanded):
                warnings.append("third_party_public_platform_never_active_scan")
                items.append(
                    NormalizedScopeItem(
                        identifier=raw_id,
                        asset_type=asset_type,
                        category="third_party_restricted",
                        eligible_for_bounty=bounty,
                        eligible_for_submission=True,
                        max_severity=severity,
                        host_regexes=(),
                        instruction=instruction,
                        warnings=tuple(warnings),
                    )
                )
                continue

            regexes = tuple(r for p in expanded if (r := domain_pattern_to_regex(p)))
            include_regexes.update(regexes)

            is_saas = any(p.endswith(THIRD_PARTY_SAAS_SUFFIXES) for p in expanded)
            category = "third_party_hosted" if is_saas else "web_target"
            if is_saas:
                warnings.append("third_party_saas_rate_capped")

            items.append(
                NormalizedScopeItem(
                    identifier=raw_id,
                    asset_type=asset_type,
                    category=category,
                    eligible_for_bounty=bounty,
                    eligible_for_submission=True,
                    max_severity=severity,
                    host_regexes=regexes,
                    instruction=instruction,
                    warnings=tuple(warnings),
                )
            )

        if proxy_json_text:
            parsed_json = json.loads(proxy_json_text)
            scope_obj = parsed_json.get("target", {}).get("scope", {})
            for inc in scope_obj.get("include", []):
                h = str(inc.get("host", "")).strip()
                if not h or h in (r"^.*\.$", r"^github\.com$", r"^gitlab\.com$"):
                    continue
                if "," in h:
                    raw_clean = h.lstrip("^").rstrip("$").replace("\\.", ".").replace(".*.", "*.")
                    for p in _expand_domain_pattern(raw_clean):
                        if rx := domain_pattern_to_regex(p):
                            include_regexes.add(rx)
                else:
                    include_regexes.add(h)

            for exc in scope_obj.get("exclude", []):
                h = str(exc.get("host", "")).strip()
                if h:
                    exclude_regexes.add(h)

        canonical_repr = json.dumps(
            {
                "program": program_name,
                "items": [(i.identifier, i.category, i.eligible_for_submission, i.eligible_for_bounty) for i in items],
                "include": sorted(include_regexes),
                "exclude": sorted(exclude_regexes),
            },
            sort_keys=True,
        ).encode("utf-8")
        snapshot_id = f"snap_{hashlib.sha256(canonical_repr).hexdigest()[:16]}"

        stats = {
            "total_rows": len(items),
            "web_targets": sum(1 for i in items if i.category in ("web_target", "third_party_hosted")),
            "hard_excludes": sum(1 for i in items if i.category == "hard_exclude"),
            "manual_seed_required": sum(1 for i in items if i.category == "manual_seed_required"),
            "third_party_restricted": sum(1 for i in items if i.category == "third_party_restricted"),
            "non_web_assets": sum(1 for i in items if i.category == "non_web_asset"),
            "bounty_eligible": sum(1 for i in items if i.eligible_for_bounty),
        }

        return ScopeSnapshot(
            snapshot_id=snapshot_id,
            program_name=program_name,
            items=tuple(items),
            include_host_regexes=tuple(sorted(include_regexes)),
            exclude_host_regexes=tuple(sorted(exclude_regexes)),
            stats=stats,
        )

    @staticmethod
    def diff_snapshots(old: ScopeSnapshot, new: ScopeSnapshot) -> ScopeDiff:
        old_map = {i.identifier: i for i in old.items}
        new_map = {i.identifier: i for i in new.items}

        added = tuple(sorted(k for k in new_map if k not in old_map))
        removed = tuple(sorted(k for k in old_map if k not in new_map))
        changed = tuple(
            sorted(
                k
                for k in (set(old_map) & set(new_map))
                if (old_map[k].category, old_map[k].eligible_for_submission, old_map[k].eligible_for_bounty)
                != (new_map[k].category, new_map[k].eligible_for_submission, new_map[k].eligible_for_bounty)
            )
        )
        return ScopeDiff(
            from_snapshot_id=old.snapshot_id,
            to_snapshot_id=new.snapshot_id,
            added=added,
            removed=removed,
            status_changed=changed,
        )
