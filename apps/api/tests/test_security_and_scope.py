from __future__ import annotations
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List
import pytest

from packages.scope_engine.engine import (
    ScopeEngine,
    ScopeRule,
    canonicalize_url_path,
    path_matches_prefix,
    validate_scope_rule_syntax,
)
from packages.tool_adapters.base import ExecutionContext, ExecutionResult, ToolAdapter, redact_sensitive
from packages.tool_adapters.registry import get_tool_registry
from app.core.rate_limit import SlidingWindowRateLimiter


# ==================== BASELINE SCOPE & SSRF TESTS (v1.0.1) ====================
def test_exclusion_overrides_wildcard_inclusion():
    engine = ScopeEngine(
        rules=[
            ScopeRule(rule_type="wildcard", value="*.example.test", is_inclusion=True),
            ScopeRule(rule_type="hostname", value="admin.example.test", is_inclusion=False),
        ],
        resolve_dns=False,
    )
    assert engine.validate("api.example.test").allowed is True
    assert engine.validate("https://app.example.test/login").allowed is True
    res_exc = engine.validate("admin.example.test")
    assert res_exc.allowed is False
    assert "exclusion" in res_exc.reason.lower()


def test_wildcard_domain_label_boundary():
    engine = ScopeEngine(
        rules=[ScopeRule(rule_type="wildcard", value="*.example.test", is_inclusion=True)],
        resolve_dns=False,
    )
    assert engine.validate("evil-example.test").allowed is False
    assert engine.validate("sub.example.test").allowed is True


@pytest.mark.parametrize(
    "ssrf_target",
    [
        "http://127.0.0.1/admin",
        "http://localhost:8080/internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.100.100.200/latest/meta-data/",
        "http://192.0.0.192/opc/v1/instance/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://metadata.google.internal/",
    ],
)
def test_ssrf_and_metadata_always_blocked(ssrf_target):
    engine = ScopeEngine(
        rules=[
            ScopeRule(rule_type="cidr", value="0.0.0.0/0", is_inclusion=True),
            ScopeRule(rule_type="wildcard", value="*.internal", is_inclusion=True),
        ],
        resolve_dns=False,
    )
    res = engine.validate(ssrf_target)
    assert res.allowed is False


@pytest.mark.parametrize(
    "permanently_blocked",
    [
        "http://127.0.0.1/",
        "http://localhost:5432/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://169.254.169.254/latest/meta-data/",
        "http://0.0.0.0/",
        "http://metadata.google.internal/",
    ],
)
def test_private_lab_mode_still_blocks_loopback_and_metadata(permanently_blocked):
    engine = ScopeEngine(
        rules=[ScopeRule(rule_type="cidr", value="0.0.0.0/0", is_inclusion=True)],
        allow_private_lab=True,
        allowed_lab_cidrs=["192.168.56.0/24"],
        resolve_dns=False,
    )
    assert engine.validate(permanently_blocked).allowed is False


def test_private_lab_cidrs_enforced():
    engine = ScopeEngine(
        rules=[ScopeRule(rule_type="cidr", value="192.168.0.0/16", is_inclusion=True)],
        allow_private_lab=True,
        allowed_lab_cidrs=["192.168.56.0/24"],
        resolve_dns=False,
    )
    assert engine.validate("http://192.168.56.101/").allowed is True
    assert engine.validate("http://192.168.1.1/").allowed is False
    assert engine.validate("http://172.17.0.2/").allowed is False


def test_expired_authorization_fail_closed():
    past = datetime.now(timezone.utc) - timedelta(hours=1)
    engine = ScopeEngine(
        rules=[ScopeRule(rule_type="domain", value="example.test", is_inclusion=True)],
        authorization_valid_until=past,
        resolve_dns=False,
    )
    res = engine.validate("example.test")
    assert res.allowed is False
    assert "expired" in res.reason.lower()


# ==================== v1.0.2 HARDENING TESTS: F-02 & F-03 & CIDR ====================
def test_f02_malformed_unknown_or_expired_exclusion_fails_closed():
    # Malformed CIDR exclusion MUST fail-closed (never silently ignored)
    eng_bad_cidr = ScopeEngine(
        rules=[
            ScopeRule(rule_type="cidr", value="93.184.216.0/24", is_inclusion=True),
            ScopeRule(rule_type="cidr", value="not-a-valid-cidr", is_inclusion=False),
        ],
        resolve_dns=False,
    )
    res1 = eng_bad_cidr.validate("93.184.216.34")
    assert res1.allowed is False
    assert "fail-closed" in res1.reason.lower()

    # Unknown exclusion rule_type MUST fail-closed
    eng_unknown = ScopeEngine(
        rules=[
            ScopeRule(rule_type="cidr", value="93.184.216.0/24", is_inclusion=True),
            ScopeRule(rule_type="regex_magic", value=".*", is_inclusion=False),
        ],
        resolve_dns=False,
    )
    assert eng_unknown.validate("93.184.216.34").allowed is False

    # Expired exclusion rule MUST fail-closed until operator reviews it
    past = datetime.now(timezone.utc) - timedelta(minutes=5)
    eng_expired_exc = ScopeEngine(
        rules=[
            ScopeRule(rule_type="cidr", value="93.184.216.0/24", is_inclusion=True),
            ScopeRule(rule_type="ip", value="93.184.216.34", is_inclusion=False, expires_at=past),
        ],
        resolve_dns=False,
    )
    res3 = eng_expired_exc.validate("93.184.216.34")
    assert res3.allowed is False
    assert "expired exclusion" in res3.reason.lower()


@pytest.mark.parametrize(
    "bad_rule",
    [
        ("unknown_type", "example.test"),
        ("cidr", "not-a-cidr"),
        ("cidr", "93.184.216.34"),
        ("ip", "999.999.999.999"),
        ("wildcard", "example.test"),
        ("url_prefix", "ftp://example.test/admin"),
        ("url_prefix", "/just-a-path"),
    ],
)
def test_f02_scope_rule_syntax_validator_rejects_invalid(bad_rule):
    with pytest.raises(ValueError):
        validate_scope_rule_syntax(bad_rule[0], bad_rule[1])


@pytest.mark.parametrize(
    "bypass_url",
    [
        "https://app.example.test/admin",
        "https://app.example.test/admin/",
        "https://app.example.test/admin/users",
        "https://app.example.test/ADMIN/users",
        "https://app.example.test//admin/users",
        "https://app.example.test/public/../admin/users",
        "https://app.example.test/%61dmin/users",
        "https://app.example.test/%2561dmin/users",
        "https://app.example.test/admin;jsessionid=123/users",
        "https://app.example.test/..;/admin/users",
    ],
)
def test_f03_url_prefix_exclusion_blocks_all_normalization_bypasses(bypass_url):
    engine = ScopeEngine(
        rules=[
            ScopeRule(rule_type="domain", value="example.test", is_inclusion=True),
            ScopeRule(rule_type="url_prefix", value="https://app.example.test/admin", is_inclusion=False),
        ],
        resolve_dns=False,
    )
    res = engine.validate(bypass_url)
    assert res.allowed is False, f"Bypass URL was wrongly allowed: {bypass_url}"


def test_f03_url_prefix_segment_boundary_does_not_overmatch():
    assert path_matches_prefix("/admin", "/admin") is True
    assert path_matches_prefix("/admin/panel", "/admin") is True
    assert path_matches_prefix("/administrator", "/admin") is False

    engine = ScopeEngine(
        rules=[
            ScopeRule(rule_type="url_prefix", value="https://app.example.test/admin", is_inclusion=True),
        ],
        resolve_dns=False,
    )
    assert engine.validate("https://app.example.test/admin/settings").allowed is True
    assert engine.validate("https://app.example.test/administrator").allowed is False


def test_cidr_target_blocked_for_private_ranges_even_without_dns():
    engine = ScopeEngine(
        rules=[ScopeRule(rule_type="cidr", value="0.0.0.0/0", is_inclusion=True)],
        allow_private_lab=False,
        resolve_dns=False,
    )
    assert engine.validate("127.0.0.0/8").allowed is False
    assert engine.validate("10.0.0.0/24").allowed is False
    assert engine.validate("93.184.216.0/24").allowed is True


# ==================== v1.0.2 HARDENING TESTS: F-04 & F-09 (NUCLEI & SQLMAP) ====================
@pytest.mark.parametrize("dangerous_tag", ["dos", "fuzz", "intrusive", "code", "headless", "bruteforce", "default-login", "rce", "sqli", "takeover"])
def test_f09_nuclei_blocks_dangerous_tags(dangerous_tag):
    reg = get_tool_registry()
    nuclei = reg.get("nuclei")
    engine = ScopeEngine(
        rules=[ScopeRule(rule_type="domain", value="example.test", is_inclusion=True)],
        resolve_dns=False,
    )
    with pytest.raises(ValueError):
        nuclei.validate_config({"tags": [dangerous_tag]}, ["https://example.test"], engine)


def test_f04_nuclei_enforces_ni_dr_and_pinned_templates(tmp_path):
    reg = get_tool_registry()
    nuclei = reg.get("nuclei")
    engine = ScopeEngine(
        rules=[ScopeRule(rule_type="domain", value="example.test", is_inclusion=True)],
        resolve_dns=False,
    )
    cfg = nuclei.validate_config({"tags": ["misconfig"], "severities": ["low", "medium"]}, ["https://example.test"], engine)
    argv = nuclei.build_argv(cfg, ["https://example.test"], str(tmp_path / "test_nuclei"))
    assert argv[0] == "nuclei"
    assert "-ni" in argv
    assert "-dr" in argv
    assert "-t" in argv
    assert "-etags" in argv


def test_sqlmap_requires_explicit_approval_and_blocks_destructive_options(tmp_path):
    reg = get_tool_registry()
    sqlmap = reg.get("sqlmap_limited")
    engine = ScopeEngine(
        rules=[ScopeRule(rule_type="domain", value="example.test", is_inclusion=True)],
        resolve_dns=False,
    )
    with pytest.raises(ValueError):
        sqlmap.validate_config({}, ["https://example.test/item?id=1"], engine, explicit_approval=False)

    cfg = sqlmap.validate_config({"parameter": "id"}, ["https://example.test/item?id=1"], engine, explicit_approval=True)
    argv = sqlmap.build_argv(cfg, ["https://example.test/item?id=1"], str(tmp_path / "test_sqlmap"))
    assert "--os-shell" not in argv
    assert "--dump-all" not in argv
    assert "--level=1" in argv
    assert "--risk=1" in argv


# ==================== v1.0.2 HARDENING TESTS: F-01, F-07, F-11, MFA, WORKER ====================
def test_f01_repository_traversal_blocked(tmp_path, monkeypatch):
    from app.core.config import settings
    from app.services.repositories import search_repository_files, read_repository_file_preview

    repos_dir = tmp_path / "repositories"
    storage_dir = tmp_path / "storage"
    (repos_dir / "SecLists").mkdir(parents=True)
    storage_dir.mkdir(parents=True)
    secret_file = storage_dir / "other_project_evidence.txt"
    secret_file.write_text("TOP_SECRET", encoding="utf-8")

    monkeypatch.setattr(settings, "REPOSITORIES_DIR", str(repos_dir))

    with pytest.raises(ValueError):
        search_repository_files("..")
    with pytest.raises(ValueError):
        read_repository_file_preview("..", "storage/other_project_evidence.txt")
    with pytest.raises(ValueError):
        read_repository_file_preview("SecLists", "../../storage/other_project_evidence.txt")


def test_f11_csv_formula_injection_neutralized():
    from app.services.reports import csv_safe_cell

    assert csv_safe_cell("=CMD|' /C calc'!A0").startswith("'")
    assert csv_safe_cell("+1+1").startswith("'")
    assert csv_safe_cell("-2+3").startswith("'")
    assert csv_safe_cell("@SUM(A1:A2)").startswith("'")
    assert csv_safe_cell("Normal Finding Title") == "Normal Finding Title"


def test_f11_unicode_content_disposition_safe():
    from app.api.v1.routes import _build_content_disposition

    hdr = _build_content_disposition("Laporan Keamanan — POLEAXE 東京 v1.0.pdf")
    # Must be strictly Latin-1 / ASCII encodable so HTTP headers never raise UnicodeEncodeError
    hdr.encode("latin-1")
    assert "filename*=UTF-8''" in hdr


def test_totp_mfa_generation_and_verification():
    from app.core.security import generate_totp_secret, totp_code_at, verify_totp_code, build_totp_uri

    secret = generate_totp_secret()
    assert len(secret) >= 16
    now_ts = 1763890000.0
    code = totp_code_at(secret, int(now_ts // 30))
    assert verify_totp_code(secret, code, now_ts=now_ts) is True
    assert verify_totp_code(secret, "000000" if code != "000000" else "999999", now_ts=now_ts) is False
    uri = build_totp_uri(secret, "operator@poleaxe.local")
    assert uri.startswith("otpauth://totp/POLEAXE")


def test_f07_token_revocation_store_blocks_logged_out_jti():
    from app.core.security import TokenRevocationStore

    store = TokenRevocationStore(redis_url=None)
    jti = "test-jti-12345"
    assert store.is_revoked(jti) is False
    store.revoke(jti, int(time.time()) + 300)
    assert store.is_revoked(jti) is True


def test_redaction_strips_secrets():
    sample = "Authorization: Bearer super_secret_token_123\nCookie: session=abc999\napi_key=my_key_val"
    clean = redact_sensitive(sample)
    assert "super_secret_token_123" not in clean
    assert "session=abc999" not in clean
    assert "my_key_val" not in clean
    assert "[REDACTED]" in clean


class _DummyPythonAdapter(ToolAdapter):
    tool_key = "dummy_py"
    name = "Dummy"
    category = "reconnaissance"
    binary_name = sys.executable

    def get_presets(self) -> Dict[str, Dict[str, Any]]:
        return {}

    def get_schema(self) -> Dict[str, Any]:
        return {}

    def validate_config(self, config, targets, scope_engine, explicit_approval=False):
        return {}

    def build_argv(self, validated_config, targets, work_dir):
        return [self.binary_name]

    def parse_and_normalize(self, result: ExecutionResult, work_dir: str):
        return {"assets": [], "findings": []}


def test_worker_nonblocking_timeout_without_newline(tmp_path):
    adapter = _DummyPythonAdapter()
    ctx = ExecutionContext(job_id="test-timeout", work_dir=str(tmp_path / "poleaxe_test_to"), timeout_seconds=1)
    res = adapter.execute([sys.executable, "-c", "import time; time.sleep(10)"], ctx)
    assert res.timed_out is True
    assert res.duration_seconds < 4.5


def test_worker_heavy_stderr_no_pipe_deadlock(tmp_path):
    adapter = _DummyPythonAdapter()
    ctx = ExecutionContext(job_id="test-stderr", work_dir=str(tmp_path / "poleaxe_test_err"), timeout_seconds=10)
    code = "import sys; [sys.stderr.write('E'*200 + '\\n') for _ in range(900)]; print('DONE_OK')"
    res = adapter.execute([sys.executable, "-c", code], ctx)
    assert res.timed_out is False
    assert res.exit_code == 0
    assert "DONE_OK" in res.stdout
    assert len(res.stderr) > 100_000


def test_auth_rate_limiter_blocks_after_threshold():
    limiter = SlidingWindowRateLimiter()
    for _ in range(3):
        allowed, _ = limiter.check("login:1.2.3.4:op@test", max_attempts=3, window_seconds=60)
        assert allowed is True
    allowed, retry_after = limiter.check("login:1.2.3.4:op@test", max_attempts=3, window_seconds=60)
    assert allowed is False
    assert retry_after >= 1


def test_config_production_fail_fast_rejects_placeholder_secrets():
    from app.core.config import Settings

    bad_secret = Settings(ENVIRONMENT="production", SECRET_KEY="REPLACE_WITH_64_CHAR_RANDOM_HEX_SECRET")
    with pytest.raises(RuntimeError):
        bad_secret.validate_startup_security()

    bad_admin_pw = Settings(
        ENVIRONMENT="production",
        SECRET_KEY="a" * 64,
        DEFAULT_ADMIN_PASSWORD="ChangeMeNow_StrongPass!2026",
    )
    with pytest.raises(RuntimeError):
        bad_admin_pw.validate_startup_security()
