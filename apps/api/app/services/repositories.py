"""
Repository Center Service (v1.0.2 Hardened - F-01 Fixed)
Manages curated local clones of SecLists, PayloadsAllTheThings, and nuclei-templates.
- Enforces strict CURATED_REPO_NAMES allowlist (blocks repo_name=".." traversal)
- Enforces Path.resolve().is_relative_to() on every directory and file access (blocks symlink escapes)
- Never auto-executes repository contents
"""
from __future__ import annotations
import hashlib
import os
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from sqlalchemy.orm import Session
from app.core.config import settings
from app.models.models import ToolResource

CURATED_REPOS = [
    {
        "name": "SecLists",
        "category": "wordlist",
        "source_url": "https://github.com/danielmiessler/SecLists.git",
        "license": "MIT",
        "description": "Curated wordlists for content discovery, fuzzing, usernames, and parameters.",
    },
    {
        "name": "PayloadsAllTheThings",
        "category": "payload_reference",
        "source_url": "https://github.com/swisskyrepo/PayloadsAllTheThings.git",
        "license": "MIT",
        "description": "Structured manual validation reference and methodology checklists per vulnerability class.",
    },
    {
        "name": "nuclei-templates",
        "category": "detection_templates",
        "source_url": "https://github.com/projectdiscovery/nuclei-templates.git",
        "license": "MIT",
        "description": "Community-curated YAML vulnerability detection templates pinned for Nuclei.",
    },
]

CURATED_REPO_MAP = {item["name"]: item for item in CURATED_REPOS}
CURATED_REPO_NAMES = frozenset(CURATED_REPO_MAP.keys())
_SYNC_LOCKS_GUARD = threading.Lock()
_SYNC_LOCKS: Dict[str, threading.Lock] = {}


def _get_repo_lock(repo_name: str) -> threading.Lock:
    with _SYNC_LOCKS_GUARD:
        lock = _SYNC_LOCKS.get(repo_name)
        if lock is None:
            lock = threading.Lock()
            _SYNC_LOCKS[repo_name] = lock
        return lock


def _resolve_repo_root(repo_name: str) -> Path:
    """Strictly validate repo_name against curated allowlist and contain within REPOSITORIES_DIR (F-01)."""
    meta = CURATED_REPO_MAP.get(repo_name)
    if not meta:
        raise ValueError(f"Unknown or disallowed repository: {repo_name}")
    repos_root = os.path.realpath(str(settings.REPOSITORIES_DIR))
    base_str = os.path.realpath(os.path.join(repos_root, meta["name"]))
    if not base_str.startswith(repos_root + os.sep):
        raise ValueError("Repository path escapes allowed root boundary.")
    return Path(base_str)


def _resolve_repo_subpath(base: Path, rel_path: str) -> Path:
    """Resolve relative subpath strictly inside a curated repository root (defeats '..' and symlinks)."""
    if "\x00" in rel_path or "\\" in rel_path:
        raise ValueError("Invalid characters in repository path.")
    cleaned = rel_path.lstrip("/")
    if any(part == ".." for part in Path(cleaned).parts):
        raise ValueError("Parent directory traversal is forbidden.")
    base_str = os.path.realpath(str(base))
    if not cleaned:
        return Path(base_str)
    target_str = os.path.realpath(os.path.join(base_str, cleaned))
    if not target_str.startswith(base_str + os.sep):
        raise ValueError("Path escapes repository boundary.")
    return Path(target_str)


def ensure_default_resources(db: Session) -> List[ToolResource]:
    base = Path(settings.REPOSITORIES_DIR)
    base.mkdir(parents=True, exist_ok=True)
    out = []
    for item in CURATED_REPOS:
        repo_path = base / item["name"]
        rec = db.query(ToolResource).filter(ToolResource.name == item["name"]).first()
        commit = _get_git_commit(repo_path)
        if not rec:
            rec = ToolResource(
                name=item["name"],
                category=item["category"],
                source_url=item["source_url"],
                local_path=str(repo_path),
                version=commit[:12] if commit else "not-synced",
                pinned_commit=commit,
                license=item["license"],
                checksum=_compute_dir_manifest_hash(repo_path),
                review_status="curated",
                last_checked_at=datetime.now(timezone.utc),
            )
            db.add(rec)
            db.commit()
            db.refresh(rec)
        else:
            if commit and rec.pinned_commit != commit:
                rec.pinned_commit = commit
                rec.version = commit[:12]
                rec.last_checked_at = datetime.now(timezone.utc)
                db.commit()
        out.append(rec)
    return out


def _get_git_commit(repo_path: Path) -> str:
    if not (repo_path / ".git").exists():
        return ""
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_path), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
        )
        return res.stdout.strip() if res.returncode == 0 else ""
    except Exception:
        return ""


def _compute_dir_manifest_hash(repo_path: Path) -> str:
    if not repo_path.exists():
        return ""
    h = hashlib.sha256()
    count = 0
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in sorted(dirs) if d != ".git"]
        for fname in sorted(files):
            h.update(f"{os.path.relpath(os.path.join(root, fname), repo_path)}\n".encode())
            count += 1
            if count >= 2000:
                return h.hexdigest()
    return h.hexdigest() if count > 0 else ""


def sync_repository(db: Session, repo_name: str) -> Dict[str, Any]:
    meta = CURATED_REPO_MAP.get(repo_name)
    if not meta:
        raise ValueError(f"Unknown curated repository: {repo_name}")
    repo_path = _resolve_repo_root(meta["name"])
    rec = db.query(ToolResource).filter(ToolResource.name == meta["name"]).first()
    if not rec:
        raise ValueError(f"Unknown curated repository: {repo_name}")

    repo_path.parent.mkdir(parents=True, exist_ok=True)

    with _get_repo_lock(meta["name"]):
        if (repo_path / ".git").exists():
            cmd = ["git", "-C", str(repo_path), "pull", "--ff-only", "--depth", "1"]
        else:
            cmd = ["git", "clone", "--depth", "1", "--", meta["source_url"], str(repo_path)]

        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300, shell=False)
        if proc.returncode != 0:
            raise RuntimeError(f"Git sync failed: {proc.stderr.strip() or proc.stdout.strip()}")

    commit = _get_git_commit(repo_path)
    rec.pinned_commit = commit
    rec.version = commit[:12] if commit else "synced"
    rec.checksum = _compute_dir_manifest_hash(repo_path)
    rec.last_checked_at = datetime.now(timezone.utc)
    db.commit()
    return {"name": rec.name, "version": rec.version, "pinned_commit": rec.pinned_commit, "status": "synced"}


def search_repository_files(repo_name: str, query: str = "", subpath: str = "", limit: int = 80) -> List[Dict[str, Any]]:
    base = _resolve_repo_root(repo_name)
    if not base.exists():
        return []

    target_dir = _resolve_repo_subpath(base, subpath)
    if not target_dir.exists() or not target_dir.is_dir():
        raise ValueError("Invalid repository path.")

    results: List[Dict[str, Any]] = []
    q = query.strip().lower()

    if q:
        for root, dirs, files in os.walk(target_dir, followlinks=False):
            dirs[:] = [d for d in sorted(dirs) if not d.startswith(".")]
            for f in sorted(files):
                if f.startswith("."):
                    continue
                full = (Path(root) / f).resolve()
                if not full.is_relative_to(base):
                    continue
                rel = str(full.relative_to(base)).replace("\\", "/")
                if q in rel.lower():
                    results.append({
                        "path": rel,
                        "name": f,
                        "is_dir": False,
                        "size_bytes": full.stat().st_size,
                    })
                    if len(results) >= limit:
                        return results
    else:
        for entry in sorted(target_dir.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            if entry.name.startswith("."):
                continue
            resolved = entry.resolve()
            if not resolved.is_relative_to(base):
                continue
            rel = str(resolved.relative_to(base)).replace("\\", "/")
            results.append({
                "path": rel,
                "name": entry.name,
                "is_dir": resolved.is_dir(),
                "size_bytes": 0 if resolved.is_dir() else resolved.stat().st_size,
            })
            if len(results) >= limit:
                break
    return results


def read_repository_file_preview(repo_name: str, rel_path: str, max_bytes: int = 32768) -> Dict[str, Any]:
    base = _resolve_repo_root(repo_name)
    target = _resolve_repo_subpath(base, rel_path)
    if not target.is_file():
        raise ValueError("File not found or path outside repository boundary.")

    size = target.stat().st_size
    with open(target, "rb") as f:
        raw = f.read(max_bytes)
    text = raw.decode("utf-8", errors="replace")
    return {
        "repo": repo_name,
        "path": rel_path,
        "size_bytes": size,
        "truncated": size > max_bytes,
        "content": text,
    }
