from __future__ import annotations

import ipaddress
import re
import socket
import threading
import time
from dataclasses import dataclass, field, replace
from typing import Callable, Iterable
from urllib.parse import urlparse

IPV4_BLOCKED_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)

IPV6_BLOCKED_NETWORKS = (
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

ALWAYS_BLOCKED_METADATA = (
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("169.254.170.2/32"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("192.0.0.192/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)

VALID_POLICY_MODES = frozenset({"target_scope", "passive_intel"})
PUBLIC_FQDN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
INTERNAL_TLD_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home", ".arpa", ".localdomain")


class EgressPolicyError(Exception):
    """Dilempar saat koneksi melanggar scope, IP, port, redirect, atau sesi dicabut."""


@dataclass(frozen=True)
class ProjectEgressPolicy:
    project_id: str
    scope_snapshot_id: str
    include_host_patterns: tuple[str, ...]
    exclude_host_patterns: tuple[str, ...] = ()
    allowed_schemes: tuple[str, ...] = ("http", "https")
    allowed_ports: tuple[int, ...] = (80, 443)
    project_lab_cidrs: tuple[str, ...] = ()
    exclude_cidrs: tuple[str, ...] = ()
    per_host_rate_limit_req_per_sec: float = 10.0
    max_redirects: int = 5
    mode: str = "target_scope"  # target_scope | passive_intel


@dataclass
class EgressDecision:
    host: str
    port: int
    scheme: str
    pinned_ip: str
    resolved_ips: tuple[str, ...]


@dataclass
class L4Telemetry:
    connect_count: int = 0
    blocked_count: int = 0
    rate_limited_count: int = 0
    upstream_reset_count: int = 0
    upstream_timeout_count: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "connect_count": self.connect_count,
            "blocked_count": self.blocked_count,
            "rate_limited_count": self.rate_limited_count,
            "upstream_reset_count": self.upstream_reset_count,
            "upstream_timeout_count": self.upstream_timeout_count,
        }


@dataclass
class _SessionState:
    job_id: str
    policy: ProjectEgressPolicy
    revoked: bool = False
    revoked_at: float | None = None
    last_activity: float = field(default_factory=time.monotonic)
    host_tokens: dict[str, list[float]] = field(default_factory=dict)
    telemetry: L4Telemetry = field(default_factory=L4Telemetry)


class EgressSessionRegistry:
    """Menyimpan kebijakan aktif per job_id + mendukung emergency stop teardown, L4 telemetry & TTL cleanup."""

    def __init__(self, revoked_ttl_sec: float = 300.0, idle_ttl_sec: float = 7200.0) -> None:
        self._lock = threading.RLock()
        self._sessions: dict[str, _SessionState] = {}
        self._revoked_ttl_sec = revoked_ttl_sec
        self._idle_ttl_sec = idle_ttl_sec

    def cleanup_expired(self) -> int:
        now = time.monotonic()
        removed = 0
        with self._lock:
            stale_ids = [
                jid
                for jid, st in self._sessions.items()
                if (st.revoked and st.revoked_at is not None and (now - st.revoked_at) >= self._revoked_ttl_sec)
                or (not st.revoked and (now - st.last_activity) >= self._idle_ttl_sec)
            ]
            for jid in stale_ids:
                self._sessions.pop(jid, None)
                removed += 1
        return removed

    def register(self, job_id: str, policy: ProjectEgressPolicy) -> None:
        if policy.mode not in VALID_POLICY_MODES:
            raise EgressPolicyError(f"Mode egress tidak dikenal: {policy.mode}")
        effective_policy = (
            replace(policy, project_lab_cidrs=())
            if policy.mode == "passive_intel"
            else policy
        )
        with self._lock:
            if len(self._sessions) >= 64:
                self.cleanup_expired()
            self._sessions[job_id] = _SessionState(job_id=job_id, policy=effective_policy)

    def revoke_session(self, job_id: str) -> bool:
        with self._lock:
            session = self._sessions.get(job_id)
            if not session:
                return False
            session.revoked = True
            session.revoked_at = time.monotonic()
            session.host_tokens.clear()
            return True

    def record_event(self, job_id: str, event: str) -> None:
        with self._lock:
            session = self._sessions.get(job_id)
            if not session:
                return
            tel = session.telemetry
            if event == "connect":
                tel.connect_count += 1
            elif event == "blocked":
                tel.blocked_count += 1
            elif event == "rate_limited":
                tel.rate_limited_count += 1
            elif event == "upstream_reset":
                tel.upstream_reset_count += 1
            elif event == "upstream_timeout":
                tel.upstream_timeout_count += 1

    def get_telemetry(self, job_id: str) -> dict[str, int] | None:
        with self._lock:
            session = self._sessions.get(job_id)
            if not session:
                return None
            return session.telemetry.to_dict()

    def get_active(self, job_id: str) -> _SessionState:
        with self._lock:
            session = self._sessions.get(job_id)
            if not session:
                raise EgressPolicyError(f"Deny-by-default: sesi egress tidak ditemukan untuk job {job_id}")
            if session.revoked:
                raise EgressPolicyError(f"Sesi egress job {job_id} telah dihentikan (emergency stop)")
            return session

    def consume_host_budget(self, job_id: str, host: str) -> None:
        with self._lock:
            session = self.get_active(job_id)
            limit = session.policy.per_host_rate_limit_req_per_sec
            if limit <= 0:
                raise EgressPolicyError("Rate limit per-host tidak valid")
            now = time.monotonic()
            session.last_activity = now
            window = [t for t in session.host_tokens.get(host, []) if now - t < 1.0]
            if len(window) >= limit:
                session.telemetry.rate_limited_count += 1
                raise EgressPolicyError(f"Per-host rate budget terlampaui untuk {host}")
            window.append(now)
            session.host_tokens[host] = window
            if len(session.host_tokens) > 256:
                session.host_tokens = {
                    h: [t for t in ts if now - t < 1.0]
                    for h, ts in session.host_tokens.items()
                    if any(now - t < 1.0 for t in ts)
                }


ResolverFn = Callable[[str, int], Iterable[str]]


def default_dns_resolver(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise EgressPolicyError(f"DNS resolver gagal untuk {host}: {exc}") from exc

    ips: list[str] = []
    for info in infos:
        ip_str = info[4][0]
        if ip_str not in ips:
            ips.append(ip_str)
    if not ips:
        raise EgressPolicyError(f"DNS resolver mengembalikan hasil kosong untuk {host}")
    return ips


class EgressPolicyEngine:
    def __init__(
        self,
        registry: EgressSessionRegistry,
        resolver: ResolverFn = default_dns_resolver,
    ) -> None:
        self.registry = registry
        self.resolver = resolver

    def validate_ip(self, ip_str: str, policy: ProjectEgressPolicy) -> None:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise EgressPolicyError(f"Format IP tidak valid: {ip_str}") from exc

        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped

        for meta_net in ALWAYS_BLOCKED_METADATA:
            if ip_obj.version == meta_net.version and ip_obj in meta_net:
                raise EgressPolicyError(f"Akses cloud metadata diblokir absolut: {ip_obj}")

        for exc_cidr in policy.exclude_cidrs:
            try:
                exc_net = ipaddress.ip_network(exc_cidr, strict=False)
            except ValueError as exc:
                raise EgressPolicyError(f"Exclude CIDR tidak valid (fail-closed): {exc_cidr}") from exc
            if ip_obj.version == exc_net.version and ip_obj in exc_net:
                raise EgressPolicyError(f"IP tujuan masuk daftar hard-exclude CIDR ({exc_net}): {ip_obj}")

        # In passive_intel mode, private/lab CIDRs are NEVER permitted
        if policy.mode != "passive_intel":
            project_lab_nets = []
            for c in policy.project_lab_cidrs:
                try:
                    project_lab_nets.append(ipaddress.ip_network(c, strict=False))
                except ValueError as exc:
                    raise EgressPolicyError(f"Lab CIDR tidak valid (fail-closed): {c}") from exc
            if any(ip_obj.version == lab_net.version and ip_obj in lab_net for lab_net in project_lab_nets):
                return

        blocked = IPV4_BLOCKED_NETWORKS if isinstance(ip_obj, ipaddress.IPv4Address) else IPV6_BLOCKED_NETWORKS
        for net in blocked:
            if ip_obj in net:
                raise EgressPolicyError(f"Tujuan IP internal/terlarang diblokir: {ip_obj}")

    def validate_url(self, job_id: str, url: str) -> EgressDecision:
        try:
            return self._validate_url_inner(job_id, url)
        except EgressPolicyError as exc:
            if "rate budget" not in str(exc).lower():
                self.registry.record_event(job_id, "blocked")
            raise

    def _validate_url_inner(self, job_id: str, url: str) -> EgressDecision:
        if any(ch in url for ch in ("\r", "\n", "\x00")):
            raise EgressPolicyError("URL mengandung karakter kontrol terlarang")
        session = self.registry.get_active(job_id)
        policy = session.policy

        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        if scheme not in policy.allowed_schemes:
            raise EgressPolicyError(f"Skema tidak diizinkan: {scheme}")

        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            raise EgressPolicyError("Hostname kosong tidak diizinkan")

        port = parsed.port or (443 if scheme == "https" else 80)
        if port not in policy.allowed_ports:
            raise EgressPolicyError(f"Port {port} di luar allowlist proyek")

        if any(re.fullmatch(pat, host, flags=re.IGNORECASE) for pat in policy.exclude_host_patterns):
            raise EgressPolicyError(f"Host {host} masuk daftar hard-exclude")

        if policy.mode == "passive_intel":
            if port not in (80, 443):
                raise EgressPolicyError(f"Port {port} diblokir pada mode passive_intel (hanya 80/443)")
            try:
                ipaddress.ip_address(host)
                raise EgressPolicyError(f"Mode passive_intel menolak IP literal: {host}")
            except ValueError:
                pass
            if not PUBLIC_FQDN_RE.match(host) or any(host.endswith(sfx) for sfx in INTERNAL_TLD_SUFFIXES):
                raise EgressPolicyError(f"Mode passive_intel menolak host non-publik: {host}")
            # If caller explicitly restricts include_host_patterns in passive_intel, honor it;
            # otherwise allow all public OSINT APIs while still enforcing exclude_host_patterns & IP/SSRF block.
            if policy.include_host_patterns and not any(
                re.fullmatch(pat, host, flags=re.IGNORECASE) for pat in policy.include_host_patterns
            ):
                raise EgressPolicyError(f"Host {host} di luar allowlist passive_intel")
        else:
            if not any(re.fullmatch(pat, host, flags=re.IGNORECASE) for pat in policy.include_host_patterns):
                raise EgressPolicyError(f"Host {host} berada di luar scope snapshot {policy.scope_snapshot_id}")

        try:
            ipaddress.ip_address(host)
            resolved_ips = [host]
        except ValueError:
            resolved_ips = list(self.resolver(host, port))

        if not resolved_ips:
            raise EgressPolicyError(f"Tidak ada IP teresolusi untuk {host}")

        for ip_str in resolved_ips:
            self.validate_ip(ip_str, policy)

        self.registry.consume_host_budget(job_id, host)

        pinned_ip = next((ip for ip in resolved_ips if ":" not in ip), resolved_ips[0])
        return EgressDecision(
            host=host,
            port=port,
            scheme=scheme,
            pinned_ip=pinned_ip,
            resolved_ips=tuple(resolved_ips),
        )
