"""
POLEAXE Scope Engine (v1.0.2 Hardened)
Fail-closed target validation with:
- Strict rule syntax validation (single & bulk import)
- Fail-closed exclusion evaluation (malformed, unknown, or expired exclusions block execution)
- Canonical URL path normalization (percent-decoding, dot-segments, //, ;params, segment boundaries)
- Domain label boundary matching, IPv4/IPv6 CIDR target & rule validation, DNS resolution
- Permanent SSRF protection against localhost/private/link-local/multicast/cloud metadata
"""
from __future__ import annotations

import ipaddress
import posixpath
import re
import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, List, Optional, Tuple
from urllib.parse import unquote, urlparse


class ScopeBlockedError(Exception):
    """Raised when a target fails fail-closed scope validation."""


VALID_RULE_TYPES = {"domain", "wildcard", "hostname", "fqdn", "ip", "cidr", "url_prefix"}
VALID_PROTOCOLS = {"http", "https", "tcp", "udp"}


@dataclass(frozen=True)
class ScopeRule:
    rule_type: str  # domain, wildcard, hostname, fqdn, ip, cidr, url_prefix
    value: str
    is_inclusion: bool = True
    ports: Optional[List[int]] = None
    protocols: Optional[List[str]] = None
    expires_at: Optional[datetime] = None


@dataclass
class ScopeValidationResult:
    allowed: bool
    target: str
    normalized_host: str
    resolved_ips: List[str] = field(default_factory=list)
    matched_rule: Optional[str] = None
    reason: str = ""
    port: Optional[int] = None
    protocol: Optional[str] = None


# Explicit SSRF & internal network block ranges (IPv4 + IPv6)
BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),          # Current network
    ipaddress.ip_network("10.0.0.0/8"),         # RFC1918 Private
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT
    ipaddress.ip_network("127.0.0.0/8"),        # Loopback
    ipaddress.ip_network("169.254.0.0/16"),     # Link-local & AWS/GCP/Azure Cloud Metadata
    ipaddress.ip_network("172.16.0.0/12"),      # RFC1918 Private
    ipaddress.ip_network("192.0.0.0/24"),       # IETF Protocol
    ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),     # RFC1918 Private
    ipaddress.ip_network("198.18.0.0/15"),      # Benchmark
    ipaddress.ip_network("198.51.100.0/24"),    # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),     # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),        # Multicast
    ipaddress.ip_network("240.0.0.0/4"),        # Reserved
    ipaddress.ip_network("::/128"),             # Unspecified IPv6
    ipaddress.ip_network("::1/128"),            # Loopback IPv6
    ipaddress.ip_network("fc00::/7"),           # Unique local IPv6
    ipaddress.ip_network("fe80::/10"),          # Link-local IPv6
    ipaddress.ip_network("ff00::/8"),           # Multicast IPv6
    ipaddress.ip_network("100::/64"),           # Discard-Only
    ipaddress.ip_network("64:ff9b::/96"),       # NAT64
    ipaddress.ip_network("2002::/16"),          # 6to4
]

ALWAYS_BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),          # Unspecified / current network
    ipaddress.ip_network("127.0.0.0/8"),        # IPv4 Loopback
    ipaddress.ip_network("169.254.0.0/16"),     # Link-local & Cloud Metadata
    ipaddress.ip_network("100.100.100.200/32"), # Alibaba Cloud Metadata
    ipaddress.ip_network("192.0.0.192/32"),     # Oracle Cloud Metadata
    ipaddress.ip_network("224.0.0.0/4"),        # Multicast
    ipaddress.ip_network("240.0.0.0/4"),        # Reserved
    ipaddress.ip_network("::/128"),             # Unspecified IPv6
    ipaddress.ip_network("::1/128"),            # Loopback IPv6
    ipaddress.ip_network("fe80::/10"),          # Link-local IPv6
    ipaddress.ip_network("ff00::/8"),           # Multicast IPv6
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IMDSv2 IPv6 Metadata
]

NON_LAB_BLOCKED_NETWORKS = [
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT
    ipaddress.ip_network("192.0.0.0/24"),       # IETF Protocol
    ipaddress.ip_network("198.18.0.0/15"),      # Benchmark
    ipaddress.ip_network("100::/64"),           # Discard-Only
    ipaddress.ip_network("64:ff9b::/96"),       # NAT64
    ipaddress.ip_network("2002::/16"),          # 6to4
]

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "instance-data",
}

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$"
)


def normalize_hostname(raw: str) -> str:
    """Normalize hostname including IDN punycode conversion and trailing dot removal."""
    host = raw.strip().lower().rstrip(".")
    if not host:
        raise ValueError("Empty hostname")
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError(f"Invalid IDN hostname: {raw}") from exc
    return host


def canonicalize_url_path(raw_path: str, allow_encoded_control_chars: bool = False) -> str:
    """
    Canonicalize a URL path for strict scope/exclusion matching (F-03):
    - Rejects raw unencoded null/CR/LF bytes unconditionally
    - Iteratively percent-decodes (defeating single/double encoding bypasses)
    - Rejects decoded null/CR/LF unless allow_encoded_control_chars=True (Validation Lab CRLF/null-byte tests)
    - Converts backslashes to forward slashes
    - Strips RFC 3986 matrix parameters (;param=val) on every path segment
    - Collapses repeated slashes (// -> /) and resolves dot-segments (/a/../b -> /b)
    - Lowercases for conservative case-insensitive path matching
    """
    if not raw_path:
        return "/"
    if "\x00" in raw_path or "\r" in raw_path or "\n" in raw_path:
        raise ValueError("URL path contains raw illegal control characters.")
    p = raw_path
    for _ in range(4):
        decoded = unquote(p)
        if decoded == p:
            break
        p = decoded
    if "\x00" in p or "\r" in p or "\n" in p:
        if not allow_encoded_control_chars:
            raise ValueError("URL path contains illegal control characters.")
        # Strip control bytes only for canonical exclusion matching so /admin%00 still matches /admin
        p = p.replace("\x00", "").replace("\r", "").replace("\n", "")
    p = p.replace("\\", "/")
    raw_segments = p.split("/")
    clean_segments = [seg.split(";", 1)[0] for seg in raw_segments]
    p = "/".join(clean_segments)
    if not p.startswith("/"):
        p = "/" + p
    norm = posixpath.normpath(p)
    while norm.startswith("//"):
        norm = norm[1:]
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm.lower()


def path_matches_prefix(target_path: str, rule_path: str) -> bool:
    """
    Segment-boundary prefix matching on canonicalized paths (F-03):
    - rule '/admin' matches '/admin', '/admin/', '/admin/users'
    - rule '/admin' does NOT match '/administrator'
    - rule '/' matches any path
    """
    t_norm = canonicalize_url_path(target_path)
    r_norm = canonicalize_url_path(rule_path)
    if r_norm == "/":
        return True
    r_clean = r_norm.rstrip("/")
    t_clean = t_norm.rstrip("/") or "/"
    return t_clean == r_clean or t_clean.startswith(r_clean + "/")


def validate_scope_rule_syntax(
    rule_type: str,
    value: str,
    ports: Optional[List[int]] = None,
    protocols: Optional[List[str]] = None,
) -> Tuple[str, str]:
    """
    Strictly validate a scope rule before storing or evaluating (F-02).
    Returns normalized (rule_type, value) or raises ValueError.
    """
    if not rule_type or not isinstance(rule_type, str):
        raise ValueError("Scope rule_type is required.")
    rt = rule_type.strip().lower()
    if rt not in VALID_RULE_TYPES:
        raise ValueError(f"Invalid scope rule_type '{rule_type}'. Allowed: {sorted(VALID_RULE_TYPES)}")

    if not value or not isinstance(value, str) or not value.strip():
        raise ValueError("Scope rule value cannot be empty.")
    val = value.strip()

    if ports is not None:
        if not isinstance(ports, list):
            raise ValueError("ports must be a list of integers.")
        for p in ports:
            if not isinstance(p, int) or isinstance(p, bool) or not (1 <= p <= 65535):
                raise ValueError(f"Invalid port in scope rule: {p}")

    if protocols is not None:
        if not isinstance(protocols, list):
            raise ValueError("protocols must be a list of strings.")
        for proto in protocols:
            if not isinstance(proto, str) or proto.strip().lower() not in VALID_PROTOCOLS:
                raise ValueError(f"Invalid protocol in scope rule: {proto}")

    if rt == "wildcard":
        if not val.startswith("*.") or len(val) < 4:
            raise ValueError(f"Wildcard rule must start with '*.': {val}")
        base = normalize_hostname(val[2:])
        if "." not in base or not HOSTNAME_RE.match(base):
            raise ValueError(f"Invalid wildcard domain: {val}")
        return rt, f"*.{base}"

    if rt in ("domain", "hostname", "fqdn"):
        norm = normalize_hostname(val)
        if not HOSTNAME_RE.match(norm):
            raise ValueError(f"Invalid {rt} syntax: {val}")
        return rt, norm

    if rt == "ip":
        try:
            ip_obj = ipaddress.ip_address(val)
        except ValueError as exc:
            raise ValueError(f"Invalid IP address in scope rule: {val}") from exc
        return rt, str(ip_obj)

    if rt == "cidr":
        if "/" not in val:
            raise ValueError(f"CIDR rule must include prefix length (e.g. /24): {val}")
        try:
            net = ipaddress.ip_network(val, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR network in scope rule: {val}") from exc
        return rt, str(net)

    if rt == "url_prefix":
        parsed = urlparse(val)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"url_prefix must be a full http(s) URL with hostname: {val}")
        host = parsed.hostname
        try:
            ipaddress.ip_address(host)
        except ValueError:
            norm_h = normalize_hostname(host)
            if not HOSTNAME_RE.match(norm_h):
                raise ValueError(f"Invalid hostname in url_prefix: {val}")
        canonicalize_url_path(parsed.path or "/")
        return rt, val

    raise ValueError(f"Unsupported rule_type: {rt}")


def is_ip_blocked(
    ip_str: str,
    allow_private: bool = False,
    allowed_lab_cidrs: Optional[List[str]] = None,
) -> Tuple[bool, str]:
    """Check IPv4, IPv6, and IPv4-mapped IPv6 against SSRF/internal blocklists."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True, f"Invalid IP address: {ip_str}"

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        ip_obj = ip_obj.ipv4_mapped

    if (
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
    ):
        return True, f"Permanently blocked loopback/link-local/metadata/multicast IP: {ip_obj}"

    for net in ALWAYS_BLOCKED_NETWORKS:
        if ip_obj.version == net.version and ip_obj in net:
            return True, f"IP {ip_obj} falls inside permanently blocked network {net}"

    if allow_private:
        if allowed_lab_cidrs:
            for cidr in allowed_lab_cidrs:
                try:
                    lab_net = ipaddress.ip_network(cidr, strict=False)
                    if ip_obj.version == lab_net.version and ip_obj in lab_net:
                        return False, ""
                except ValueError:
                    continue
            if ip_obj.is_private:
                return True, f"Private IP {ip_obj} is outside configured ALLOWED_LAB_CIDRS."
        for net in NON_LAB_BLOCKED_NETWORKS:
            if ip_obj.version == net.version and ip_obj in net:
                return True, f"Non-lab special-purpose IP blocked: {ip_obj} ({net})"
        return False, ""

    if ip_obj.is_private:
        return True, f"Blocked private IP address (SSRF protection): {ip_obj}"

    for net in BLOCKED_NETWORKS:
        if ip_obj.version == net.version and ip_obj in net:
            return True, f"IP {ip_obj} falls inside blocked network {net}"

    return False, ""


def is_cidr_target_blocked(
    cidr_str: str,
    allow_private: bool = False,
    allowed_lab_cidrs: Optional[List[str]] = None,
) -> Tuple[bool, str]:
    """Check a CIDR target for overlap with any blocked/internal/metadata network."""
    try:
        target_net = ipaddress.ip_network(cidr_str, strict=False)
    except ValueError:
        return True, f"Invalid CIDR target: {cidr_str}"

    for blocked in ALWAYS_BLOCKED_NETWORKS:
        if target_net.version == blocked.version and target_net.overlaps(blocked):
            return True, f"CIDR target {target_net} overlaps permanently blocked network {blocked}"

    if allow_private:
        if allowed_lab_cidrs:
            for cidr in allowed_lab_cidrs:
                try:
                    lab_net = ipaddress.ip_network(cidr, strict=False)
                    if target_net.version == lab_net.version and target_net.subnet_of(lab_net):
                        return False, ""
                except ValueError:
                    continue
            if target_net.is_private:
                return True, f"Private CIDR target {target_net} is not contained within ALLOWED_LAB_CIDRS."
        for blocked in NON_LAB_BLOCKED_NETWORKS:
            if target_net.version == blocked.version and target_net.overlaps(blocked):
                return True, f"CIDR target {target_net} overlaps non-lab blocked network {blocked}"
        return False, ""

    for blocked in BLOCKED_NETWORKS:
        if target_net.version == blocked.version and target_net.overlaps(blocked):
            return True, f"CIDR target {target_net} overlaps blocked network {blocked}"

    return False, ""


def domain_matches_wildcard(host: str, pattern: str) -> bool:
    """
    Strict domain label boundary matching.
    *.example.test matches a.example.test and b.a.example.test,
    does NOT match evil-example.test and does NOT match bare example.test unless specified.
    """
    pattern = normalize_hostname(pattern.lstrip("*."))
    host = normalize_hostname(host)
    if host == pattern:
        return False
    return host.endswith("." + pattern)


def extract_target_parts(
    target: str,
    allow_encoded_control_chars: bool = False,
) -> Tuple[str, Optional[int], Optional[str], str]:
    """Parse URL, host:port, IP, CIDR, or domain into (host, port, protocol, path)."""
    if not isinstance(target, str):
        raise ValueError("Target must be a string")
    if any(ch in target for ch in ("\r", "\n", "\t", "\x00")):
        raise ValueError("Target contains forbidden control characters (CR/LF/TAB/NUL).")
    raw = target.strip()
    if not raw:
        raise ValueError("Empty target")
    if any(ch.isspace() for ch in raw):
        raise ValueError("Target must not contain embedded whitespace.")

    protocol: Optional[str] = None
    port: Optional[int] = None
    path: str = ""

    if "://" in raw:
        parsed = urlparse(raw)
        if not parsed.hostname:
            raise ValueError(f"Could not extract hostname from URL: {raw}")
        protocol = parsed.scheme.lower()
        if protocol not in ("http", "https"):
            raise ValueError(f"Unsupported URL scheme '{protocol}' (only http/https allowed)")
        host = parsed.hostname
        port = parsed.port or (443 if protocol == "https" else 80)
        raw_path = parsed.path or "/"
        if parsed.params:
            raw_path = f"{raw_path};{parsed.params}"
        path = canonicalize_url_path(raw_path, allow_encoded_control_chars=allow_encoded_control_chars)
    else:
        if "/" in raw and not raw.startswith("http"):
            try:
                net = ipaddress.ip_network(raw, strict=False)
                return str(net), None, None, ""
            except ValueError:
                pass
        parsed = urlparse(f"//{raw}")
        if not parsed.hostname:
            raise ValueError(f"Invalid target format: {raw}")
        host = parsed.hostname
        port = parsed.port
        raw_path = parsed.path or ""
        if parsed.params:
            raw_path = f"{raw_path};{parsed.params}"
        path = canonicalize_url_path(raw_path, allow_encoded_control_chars=allow_encoded_control_chars) if raw_path else ""

    try:
        ip_obj = ipaddress.ip_address(host)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            host = str(ip_obj.ipv4_mapped)
        else:
            host = str(ip_obj)
    except ValueError:
        host = normalize_hostname(host)
        if not HOSTNAME_RE.match(host):
            raise ValueError(f"Invalid hostname syntax: {host}")

    return host, port, protocol, path


class ScopeEngine:
    """Fail-closed scope engine enforcing inclusion, exclusion, expiry, and SSRF controls."""

    def __init__(
        self,
        rules: Iterable[ScopeRule],
        authorization_valid_until: Optional[datetime] = None,
        allow_private_lab: bool = False,
        resolve_dns: bool = False,
        allowed_lab_cidrs: Optional[List[str]] = None,
    ):
        self.rules = list(rules)
        self.authorization_valid_until = authorization_valid_until
        self.allow_private_lab = allow_private_lab
        self.resolve_dns = resolve_dns
        self.allowed_lab_cidrs = list(allowed_lab_cidrs) if allowed_lab_cidrs else None

    def _is_rule_active(self, rule: ScopeRule, now: datetime) -> bool:
        if rule.expires_at is None:
            return True
        exp = rule.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return exp >= now

    def _matches_rule(
        self,
        rule: ScopeRule,
        host: str,
        port: Optional[int],
        protocol: Optional[str],
        path: str,
        resolved_ips: List[str],
    ) -> bool:
        if rule.protocols and protocol and protocol not in [p.lower() for p in rule.protocols]:
            return False
        if rule.ports and port is not None and port not in rule.ports:
            return False

        rt = rule.rule_type.lower()
        val = rule.value.strip()

        if rt == "wildcard":
            if val.startswith("*."):
                return domain_matches_wildcard(host, val)
            return False

        if rt in ("domain", "hostname", "fqdn"):
            norm_val = normalize_hostname(val)
            if rt == "domain":
                return host == norm_val or host.endswith("." + norm_val)
            return host == norm_val

        if rt == "ip":
            try:
                rule_ip = ipaddress.ip_address(val)
                if isinstance(rule_ip, ipaddress.IPv6Address) and rule_ip.ipv4_mapped:
                    rule_ip = rule_ip.ipv4_mapped
                candidates = [host] + resolved_ips
                for c in candidates:
                    try:
                        c_ip = ipaddress.ip_address(c)
                        if isinstance(c_ip, ipaddress.IPv6Address) and c_ip.ipv4_mapped:
                            c_ip = c_ip.ipv4_mapped
                        if c_ip == rule_ip:
                            return True
                    except ValueError:
                        continue
            except ValueError:
                return False
            return False

        if rt == "cidr":
            try:
                net = ipaddress.ip_network(val, strict=False)
                if "/" in host:
                    try:
                        t_net = ipaddress.ip_network(host, strict=False)
                        if t_net.version == net.version:
                            return t_net.overlaps(net) if not rule.is_inclusion else t_net.subnet_of(net)
                    except ValueError:
                        pass
                candidates = [host] + resolved_ips
                for c in candidates:
                    try:
                        c_ip = ipaddress.ip_address(c)
                        if isinstance(c_ip, ipaddress.IPv6Address) and c_ip.ipv4_mapped:
                            c_ip = c_ip.ipv4_mapped
                        if c_ip.version == net.version and c_ip in net:
                            return True
                    except ValueError:
                        continue
            except ValueError:
                return False
            return False

        if rt == "url_prefix":
            parsed_rule = urlparse(val)
            if not parsed_rule.hostname:
                return False
            try:
                rule_ip = ipaddress.ip_address(parsed_rule.hostname)
                rule_host = str(rule_ip.ipv4_mapped if isinstance(rule_ip, ipaddress.IPv6Address) and rule_ip.ipv4_mapped else rule_ip)
            except ValueError:
                rule_host = normalize_hostname(parsed_rule.hostname)
            if host != rule_host:
                return False

            rule_scheme = (parsed_rule.scheme or "").lower()
            rule_port = parsed_rule.port or (443 if rule_scheme == "https" else 80 if rule_scheme == "http" else None)
            if rule.is_inclusion:
                if rule_scheme and protocol and protocol != rule_scheme:
                    return False
                if rule_port is not None and port is not None and port != rule_port:
                    return False
            else:
                if parsed_rule.port is not None and port is not None and port != parsed_rule.port:
                    return False

            raw_rule_path = parsed_rule.path or "/"
            if parsed_rule.params:
                raw_rule_path = f"{raw_rule_path};{parsed_rule.params}"
            return path_matches_prefix(path or "/", raw_rule_path)

        return False

    def validate(self, target: str, allow_encoded_control_chars: bool = False) -> ScopeValidationResult:
        now = datetime.now(timezone.utc)

        # 1. Fail-closed authorization expiry check
        if self.authorization_valid_until is not None:
            exp = self.authorization_valid_until
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp < now:
                return ScopeValidationResult(
                    allowed=False,
                    target=target,
                    normalized_host="",
                    reason="Project authorization has expired (fail-closed).",
                )

        # 2. Fail-closed check on ALL EXCLUSION rules (F-02):
        # Never silently ignore malformed, unknown-type, or expired exclusions!
        all_exclusions = [r for r in self.rules if not r.is_inclusion]
        for exc_rule in all_exclusions:
            try:
                validate_scope_rule_syntax(
                    exc_rule.rule_type,
                    exc_rule.value,
                    ports=exc_rule.ports,
                    protocols=exc_rule.protocols,
                )
            except ValueError as err:
                return ScopeValidationResult(
                    allowed=False,
                    target=target,
                    normalized_host="",
                    matched_rule=f"EXCLUDE_INVALID:{exc_rule.rule_type}:{exc_rule.value}",
                    reason=f"Malformed or unknown exclusion rule blocks execution (fail-closed): {err}",
                )
            if not self._is_rule_active(exc_rule, now):
                return ScopeValidationResult(
                    allowed=False,
                    target=target,
                    normalized_host="",
                    matched_rule=f"EXCLUDE_EXPIRED:{exc_rule.rule_type}:{exc_rule.value}",
                    reason=(
                        f"Expired exclusion rule ({exc_rule.rule_type}: {exc_rule.value}) blocks execution (fail-closed). "
                        f"Review and renew or remove the exclusion rule."
                    ),
                )

        # 3. Parse target
        try:
            host, port, protocol, path = extract_target_parts(
                target,
                allow_encoded_control_chars=allow_encoded_control_chars,
            )
        except ValueError as exc:
            return ScopeValidationResult(
                allowed=False,
                target=target,
                normalized_host="",
                reason=f"Target parsing failed (fail-closed): {exc}",
            )

        # 4. Hostname blocklist
        if host in BLOCKED_HOSTNAMES or host.endswith(".localhost") or host.endswith(".internal"):
            return ScopeValidationResult(
                allowed=False,
                target=target,
                normalized_host=host,
                port=port,
                protocol=protocol,
                reason=f"Hostname '{host}' is permanently blocked by SSRF policy.",
            )

        # 5. Direct CIDR / IP check & optional DNS resolution (IPv4 + IPv6)
        resolved_ips: List[str] = []
        is_literal_ip = False
        is_cidr_target = False

        if "/" in host:
            try:
                ipaddress.ip_network(host, strict=False)
                is_cidr_target = True
            except ValueError:
                pass

        if is_cidr_target:
            blocked, msg = is_cidr_target_blocked(
                host,
                allow_private=self.allow_private_lab,
                allowed_lab_cidrs=self.allowed_lab_cidrs,
            )
            if blocked:
                return ScopeValidationResult(
                    allowed=False,
                    target=target,
                    normalized_host=host,
                    port=port,
                    protocol=protocol,
                    reason=msg,
                )
        else:
            try:
                ipaddress.ip_address(host)
                is_literal_ip = True
                resolved_ips = [host]
            except ValueError:
                pass

            if is_literal_ip:
                blocked, msg = is_ip_blocked(
                    host,
                    allow_private=self.allow_private_lab,
                    allowed_lab_cidrs=self.allowed_lab_cidrs,
                )
                if blocked:
                    return ScopeValidationResult(
                        allowed=False,
                        target=target,
                        normalized_host=host,
                        resolved_ips=resolved_ips,
                        port=port,
                        protocol=protocol,
                        reason=msg,
                    )
            elif self.resolve_dns:
                try:
                    infos = socket.getaddrinfo(host, port or 80, proto=socket.IPPROTO_TCP)
                    seen = set()
                    for info in infos:
                        ip_str = info[4][0]
                        if ip_str not in seen:
                            seen.add(ip_str)
                            resolved_ips.append(ip_str)
                except socket.gaierror as exc:
                    return ScopeValidationResult(
                        allowed=False,
                        target=target,
                        normalized_host=host,
                        port=port,
                        protocol=protocol,
                        reason=f"DNS resolution failed (fail-closed): {exc}",
                    )

                for ip_str in resolved_ips:
                    blocked, msg = is_ip_blocked(
                        ip_str,
                        allow_private=self.allow_private_lab,
                        allowed_lab_cidrs=self.allowed_lab_cidrs,
                    )
                    if blocked:
                        return ScopeValidationResult(
                            allowed=False,
                            target=target,
                            normalized_host=host,
                            resolved_ips=resolved_ips,
                            port=port,
                            protocol=protocol,
                            reason=f"Resolved IP blocked: {msg}",
                        )

        # 6. Evaluate EXCLUSIONS FIRST
        for rule in all_exclusions:
            if self._matches_rule(rule, host, port, protocol, path, resolved_ips):
                return ScopeValidationResult(
                    allowed=False,
                    target=target,
                    normalized_host=host,
                    resolved_ips=resolved_ips,
                    matched_rule=f"EXCLUDE:{rule.rule_type}:{rule.value}",
                    port=port,
                    protocol=protocol,
                    reason=f"Target matched exclusion rule ({rule.rule_type}: {rule.value}).",
                )

        # 7. Evaluate active INCLUSIONS
        inclusions = [r for r in self.rules if r.is_inclusion and self._is_rule_active(r, now)]
        for rule in inclusions:
            try:
                validate_scope_rule_syntax(
                    rule.rule_type,
                    rule.value,
                    ports=rule.ports,
                    protocols=rule.protocols,
                )
            except ValueError:
                continue
            if self._matches_rule(rule, host, port, protocol, path, resolved_ips):
                return ScopeValidationResult(
                    allowed=True,
                    target=target,
                    normalized_host=host,
                    resolved_ips=resolved_ips,
                    matched_rule=f"INCLUDE:{rule.rule_type}:{rule.value}",
                    port=port,
                    protocol=protocol,
                    reason=f"Target matched inclusion rule ({rule.rule_type}: {rule.value}).",
                )

        # 8. Default Deny (Fail-closed)
        return ScopeValidationResult(
            allowed=False,
            target=target,
            normalized_host=host,
            resolved_ips=resolved_ips,
            port=port,
            protocol=protocol,
            reason="Target did not match any active inclusion rule (fail-closed).",
        )

    def assert_allowed(self, target: str, allow_encoded_control_chars: bool = False) -> ScopeValidationResult:
        res = self.validate(target, allow_encoded_control_chars=allow_encoded_control_chars)
        if not res.allowed:
            raise ScopeBlockedError(res.reason)
        return res
