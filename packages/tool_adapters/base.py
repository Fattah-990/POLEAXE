"""
POLEAXE Tool Adapter Base Contract (Blueprint Section 9)
- Strict argv list execution with shell=False (NO bash -c, NO shell interpolation)
- Parameter schema validation & safe presets
- Output redaction for tokens, cookies, API keys, passwords
- Real-time line streaming callback + timeout & cancellation support
"""
from __future__ import annotations

import os
import re
import shlex
import shutil
import queue
import signal
import subprocess
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional

from packages.scope_engine.engine import ScopeEngine, ScopeBlockedError


SECRET_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic|token)\s+)[^\s\r\n\"']+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:set-)?cookie\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(x-(?:api-key|auth-token|access-token)\s*:\s*)[^\s\r\n\"']+"), r"\1[REDACTED]"),
    (re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:@/\s]+:)[^@/\s]+(@)"), r"\1[REDACTED]\2"),
    (re.compile(r"(?i)((?:api[_-]?key|secret|token|password|passwd|access_token)\s*[=:]\s*)[^\s&\"',\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?:github_pat_[A-Za-z0-9_]{20,}|gh[opsu]_[A-Za-z0-9]{36})"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "[REDACTED_JWT]"),
]


def redact_sensitive(text: str, extra_secrets: Optional[Iterable[str]] = None) -> str:
    if not text:
        return text
    redacted = text
    if extra_secrets:
        unique_secrets = sorted(
            {s for s in extra_secrets if isinstance(s, str) and len(s) >= 4},
            key=len,
            reverse=True,
        )
        for sec in unique_secrets:
            redacted = redacted.replace(sec, "[REDACTED_VAULT]")
    for pattern, repl in SECRET_PATTERNS:
        redacted = pattern.sub(repl, redacted)
    return redacted



HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")


def parse_custom_headers(raw_headers: Any) -> List[str]:
    """Validate and normalize optional RoE custom HTTP headers (anti-CRLF injection)."""
    if not raw_headers:
        return []
    items: List[str] = []
    if isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            items.append(f"{k}: {v}")
    elif isinstance(raw_headers, list):
        items.extend(str(x) for x in raw_headers)
    elif isinstance(raw_headers, str):
        for line in raw_headers.splitlines():
            for part in line.split(";;"):
                if part.strip():
                    items.append(part.strip())
    else:
        raise ValueError("custom_headers must be a string, list, or object.")

    cleaned: List[str] = []
    for item in items:
        if "\r" in item or "\n" in item or "\x00" in item:
            raise ValueError("custom_headers must not contain CR/LF/NUL characters.")
        if ":" not in item:
            raise ValueError(f"Invalid header format (expected 'Name: Value'): {item}")
        name, value = item.split(":", 1)
        name = name.strip()
        value = value.strip()
        if not HEADER_NAME_RE.match(name):
            raise ValueError(f"Invalid HTTP header name: {name}")
        if len(value) > 2048:
            raise ValueError(f"Header value too long for {name}")
        cleaned.append(f"{name}: {value}")

    if len(cleaned) > 10:
        raise ValueError("Maximum 10 custom headers allowed per job.")
    return cleaned


@dataclass
class NormalizedAsset:
    asset_type: str  # domain, subdomain, url, ip, endpoint
    canonical_value: str
    source_tool: str
    confidence: str = "medium"
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class NormalizedFinding:
    title: str
    severity: str       # critical, high, medium, low, info
    confidence: str     # high, medium, low
    affected_asset: str
    endpoint: str = ""
    description: str = ""
    impact: str = ""
    remediation: str = ""
    cve: Optional[str] = None
    cwe: Optional[str] = None
    references: List[str] = field(default_factory=list)
    raw_evidence: str = ""
    source_tool: str = ""


@dataclass
class ExecutionContext:
    job_id: str
    work_dir: str
    timeout_seconds: int = 300
    env_overrides: Dict[str, str] = field(default_factory=dict)
    on_log: Optional[Callable[[str, str], None]] = None  # (stream, line)
    is_cancelled: Optional[Callable[[], bool]] = None
    repositories_dir: str = "/data/repositories"
    extra_redact_values: List[str] = field(default_factory=list)


@dataclass
class ExecutionResult:
    exit_code: int
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool = False
    cancelled: bool = False
    binary_missing: bool = False
    artifacts: Dict[str, str] = field(default_factory=dict)


class ToolAdapter(ABC):
    tool_key: str = ""
    name: str = ""
    category: str = ""  # reconnaissance, scanning, validation
    binary_name: str = ""
    adapter_version: str = "1.0.0"
    risk_class: str = "low"  # low, medium, high
    requires_explicit_approval: bool = False
    description: str = ""
    official_source: str = ""
    license: str = ""
    default_preset: str = "safe"

    @abstractmethod
    def get_presets(self) -> Dict[str, Dict[str, Any]]:
        """Return named safe presets with impact descriptions and parameter defaults."""

    @abstractmethod
    def get_schema(self) -> Dict[str, Any]:
        """Return JSON-serializable UI form schema for schema-driven frontend rendering."""

    @abstractmethod
    def validate_config(
        self,
        config: Dict[str, Any],
        targets: List[str],
        scope_engine: ScopeEngine,
        explicit_approval: bool = False,
    ) -> Dict[str, Any]:
        """Validate targets against ScopeEngine and sanitize/bound all parameters."""

    @abstractmethod
    def build_argv(self, validated_config: Dict[str, Any], targets: List[str], work_dir: str) -> List[str]:
        """Build safe argument array (shell=False). Never accept raw user shell strings."""

    def format_command_preview(self, argv: List[str]) -> str:
        """Human-readable, redacted preview of the exact argv command."""
        return redact_sensitive(" ".join(shlex.quote(arg) for arg in argv))

    def check_binary(self) -> Optional[str]:
        return shutil.which(self.binary_name)

    def execute(self, argv: List[str], ctx: ExecutionContext) -> ExecutionResult:
        """
        Execute binary directly via subprocess.Popen(argv, shell=False).
        Uses concurrent stdout/stderr reader threads + bounded queue to eliminate
        pipe deadlocks and guarantee responsive timeout & cancellation even when
        child processes emit no newlines.
        """
        start = time.monotonic()
        binary_path = self.check_binary()
        if not binary_path:
            msg = (
                f"Tool binary '{self.binary_name}' is not installed in this execution container. "
                f"Ensure you are running inside the POLEAXE hardened worker container (workers/execution/Dockerfile)."
            )
            if ctx.on_log:
                ctx.on_log("stderr", msg)
            return ExecutionResult(
                exit_code=127,
                stdout="",
                stderr=msg,
                duration_seconds=time.monotonic() - start,
                binary_missing=True,
            )

        safe_argv = [binary_path] + argv[1:]
        os.makedirs(ctx.work_dir, exist_ok=True)

        # Minimal clean environment; never expose backend secrets
        xdg_cfg = os.path.join(ctx.work_dir, ".config")
        xdg_cache = os.path.join(ctx.work_dir, ".cache")
        os.makedirs(xdg_cfg, exist_ok=True)
        os.makedirs(xdg_cache, exist_ok=True)
        clean_env = {
            "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
            "HOME": ctx.work_dir,
            "TMPDIR": ctx.work_dir,
            "XDG_CONFIG_HOME": xdg_cfg,
            "XDG_CACHE_HOME": xdg_cache,
            "LANG": "C.UTF-8",
        }
        clean_env.update(ctx.env_overrides)

        stdout_lines: List[str] = []
        stderr_lines: List[str] = []
        timed_out = False
        cancelled = False
        max_lines_per_stream = 20_000

        proc = subprocess.Popen(
            safe_argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            cwd=ctx.work_dir,
            env=clean_env,
            shell=False,  # STRICT SECURITY REQUIREMENT: NEVER True
            text=True,
            errors="replace",
            bufsize=1,
            start_new_session=True,
        )

        event_q: "queue.Queue[tuple[str, str]]" = queue.Queue(maxsize=4096)
        stdout_done = threading.Event()
        stderr_done = threading.Event()

        def _reader(stream_name: str, pipe, done_event: threading.Event):
            try:
                for raw_line in iter(pipe.readline, ""):
                    clean = redact_sensitive(raw_line.rstrip("\r\n"), ctx.extra_redact_values)
                    try:
                        event_q.put((stream_name, clean), timeout=1.0)
                    except queue.Full:
                        # Drop excess lines under extreme flood rather than deadlocking the child
                        pass
            except Exception:
                pass
            finally:
                try:
                    pipe.close()
                except Exception:
                    pass
                done_event.set()

        t_out = threading.Thread(target=_reader, args=("stdout", proc.stdout, stdout_done), daemon=True)
        t_err = threading.Thread(target=_reader, args=("stderr", proc.stderr, stderr_done), daemon=True)
        t_out.start()
        t_err.start()

        def _terminate_process_group():
            try:
                pgid = os.getpgid(proc.pid)
                os.killpg(pgid, signal.SIGTERM)
            except ProcessLookupError:
                return
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass

        try:
            deadline = start + ctx.timeout_seconds
            while True:
                # Drain any queued output lines with short 100ms timeout
                try:
                    stream_name, line = event_q.get(timeout=0.1)
                    target_list = stdout_lines if stream_name == "stdout" else stderr_lines
                    if len(target_list) < max_lines_per_stream:
                        target_list.append(line)
                    if ctx.on_log:
                        ctx.on_log(stream_name, line)
                except queue.Empty:
                    pass

                # Responsive cancellation check (never blocked on readline)
                if not cancelled and not timed_out and ctx.is_cancelled and ctx.is_cancelled():
                    cancelled = True
                    _terminate_process_group()
                    break

                # Responsive timeout check (never blocked on readline)
                if not cancelled and not timed_out and time.monotonic() > deadline:
                    timed_out = True
                    _terminate_process_group()
                    break

                if proc.poll() is not None and stdout_done.is_set() and stderr_done.is_set() and event_q.empty():
                    break

            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)

            # Drain remaining buffered lines after exit
            while not event_q.empty():
                try:
                    stream_name, line = event_q.get_nowait()
                    target_list = stdout_lines if stream_name == "stdout" else stderr_lines
                    if len(target_list) < max_lines_per_stream:
                        target_list.append(line)
                    if ctx.on_log:
                        ctx.on_log(stream_name, line)
                except queue.Empty:
                    break
        finally:
            if proc.poll() is None:
                _terminate_process_group()

        return ExecutionResult(
            exit_code=proc.returncode if proc.returncode is not None else -1,
            stdout="\n".join(stdout_lines),
            stderr="\n".join(stderr_lines),
            duration_seconds=round(time.monotonic() - start, 3),
            timed_out=timed_out,
            cancelled=cancelled,
        )

    @abstractmethod
    def parse_and_normalize(
        self, result: ExecutionResult, work_dir: str
    ) -> Dict[str, Any]:
        """Parse raw stdout/artifacts into {'assets': [...], 'findings': [...]}."""

    def _validate_all_targets(self, targets: List[str], scope_engine: ScopeEngine) -> List[str]:
        if not targets:
            raise ValueError("At least one target is required.")
        validated = []
        for t in targets:
            if not isinstance(t, str) or any(ch in t for ch in ("\r", "\n", "\x00")):
                raise ValueError("Target contains forbidden control characters.")
            scope_engine.assert_allowed(t)
            validated.append(t.strip())
        return validated

    def _validate_passive_domain_targets(self, targets: List[str], scope_engine: ScopeEngine) -> List[str]:
        """
        Validate targets for 100% passive OSINT tools (subfinder, passive amass, gau).
        Supports wildcard scope inputs (e.g. '*.example.com' or apex covered by '*.example.com')
        without weakening fail-closed exclusions or SSRF controls.
        """
        if not targets:
            raise ValueError("At least one target is required.")

        passive_engine = ScopeEngine(
            rules=scope_engine.rules,
            authorization_valid_until=scope_engine.authorization_valid_until,
            allow_private_lab=scope_engine.allow_private_lab,
            resolve_dns=False,
            allowed_lab_cidrs=scope_engine.allowed_lab_cidrs,
        )
        validated: List[str] = []
        for raw in targets:
            t = raw.strip()
            if not t:
                continue
            if t.startswith("*."):
                base = t[2:].strip().lstrip(".")
                if not base or "." not in base:
                    raise ScopeBlockedError(f"Invalid wildcard domain target: {t}")
                # Reject if the base domain itself is explicitly excluded
                base_check = passive_engine.validate(base)
                if base_check.matched_rule and base_check.matched_rule.startswith("EXCLUDE"):
                    raise ScopeBlockedError(base_check.reason)
                passive_engine.assert_allowed(f"poleaxe-scope-probe.{base}")
                validated.append(base)
                continue

            res = passive_engine.validate(t)
            if res.allowed:
                validated.append(t)
                continue

            # If apex domain was not directly matched (and NOT excluded/SSRF-blocked),
            # allow passive discovery when an active wildcard rule '*.<apex>' covers its subdomains.
            if res.matched_rule is None and res.normalized_host and "." in res.normalized_host:
                probe = passive_engine.validate(f"poleaxe-scope-probe.{res.normalized_host}")
                if probe.allowed and probe.matched_rule and probe.matched_rule.startswith("INCLUDE:wildcard:"):
                    validated.append(t)
                    continue

            raise ScopeBlockedError(res.reason)
        if not validated:
            raise ValueError("At least one target is required.")
        return validated
