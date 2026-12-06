import asyncio
import ipaddress
import math
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.config import Settings
from app.database import Base
from app.models import LEGACY_TENANT_ID, Assessment, AssessmentJob, Asset, Tenant
from app.routes.jobs import JOB_QUEUE_ADMISSION_LOCK_KEY
from app.services.assessment_store import add_assessment_result
from app.services.audit import record_audit_event, verify_audit_chain
from app.services.controls import controls_for_findings
from app.services.dns_posture import inspect_dns_posture
from app.services.https_probe import HttpsProbeError, inspect_https_endpoint
from app.services.jobs import claim_next_job, enqueue_assessment_job
from app.services.network_safety import is_public_unicast_ip
from app.services.request_limits import RequestBodySizeLimitMiddleware
from app.services.risk import calculate_risk
from app.services.scope import ScopeViolation, normalize_domain
from app.services.secrets import scan_directory
from app.services.security_headers import evaluate_security_headers
from app.services.security_monitor import classify_security_response
from app.worker import WORKER_TICK_LOCK_KEY, PermanentJobError, validate_job_asset


def test_advisory_lock_keys_are_distinct():
    assert JOB_QUEUE_ADMISSION_LOCK_KEY != WORKER_TICK_LOCK_KEY


@pytest.mark.parametrize(
    ("raw_ip", "expected"),
    [
        ("93.184.216.34", True),
        ("2606:2800:220:1:248:1893:25c8:1946", True),
        ("224.0.0.1", False),
        ("ff02::1", False),
        ("ff0e::1", False),
        ("64:ff9b::127.0.0.1", False),
        ("64:ff9b::10.0.0.1", False),
        ("64:ff9b:1::192.168.1.1", False),
        ("::ffff:127.0.0.1", False),
        ("::ffff:93.184.216.34", False),
        ("127.0.0.1", False),
        ("169.254.169.254", False),
    ],
)
def test_is_public_unicast_ip_blocks_multicast_nat64_and_mapped(raw_ip, expected):
    assert is_public_unicast_ip(ipaddress.ip_address(raw_ip)) is expected


def test_https_probe_rejects_crlf_hostname_and_multicast_address():
    with pytest.raises(HttpsProbeError, match="valid DNS hostname"):
        asyncio.run(inspect_https_endpoint("example.com\r\nX-Injected: 1", ["93.184.216.34"]))
    with pytest.raises(HttpsProbeError, match="non-public IP"):
        asyncio.run(inspect_https_endpoint("example.com", ["224.0.0.1"]))
    with pytest.raises(HttpsProbeError, match="non-public IP"):
        asyncio.run(inspect_https_endpoint("example.com", ["64:ff9b::127.0.0.1"]))


def test_scope_normalize_domain_raises_scope_violation_on_invalid_idna():
    with pytest.raises(ScopeViolation, match="IDNA"):
        normalize_domain(f"{'é' * 60}.example.com")


def test_dns_posture_joins_multi_chunk_txt_and_allows_dmarc_whitespace(monkeypatch):
    class ChunkedTxtRecord:
        def __init__(self, chunks):
            self.strings = chunks

        def to_text(self):
            return " ".join(f'"{chunk.decode()}"' for chunk in self.strings)

    class TextOnlyTxtRecord:
        def __init__(self, text):
            self._text = text

        def to_text(self):
            return self._text

    class FakeResolver:
        def resolve(self, name, record_type, lifetime=None):
            if record_type == "TXT" and name == "example.com":
                return [ChunkedTxtRecord([b"v=spf1 incl", b"ude:_spf.example.com -all"])]
            if record_type == "TXT" and name == "_dmarc.example.com":
                return [TextOnlyTxtRecord('"v=DMARC1; p=reject " "; rua=mailto:d@example.com"')]
            if record_type == "TXT" and name == "_mta-sts.example.com":
                return [TextOnlyTxtRecord('"v=STSv1; id=1"')]
            if record_type == "TXT" and name == "_smtp._tls.example.com":
                return [TextOnlyTxtRecord('"v=TLSRPTv1; rua=mailto:r@example.com"')]
            if record_type == "CAA":
                return [TextOnlyTxtRecord('0 issue "letsencrypt.org"')]
            if record_type == "MX":
                return [TextOnlyTxtRecord("10 mail.example.com.")]
            return []

    monkeypatch.setattr("app.services.dns_posture.dns.resolver.Resolver", FakeResolver)
    evidence, findings = inspect_dns_posture("example.com", timeout=2.0)
    assert evidence["spf"] is True
    assert evidence["dmarc"] is True
    assert evidence["dmarc_policy"] == "reject"
    assert findings == []


def test_security_headers_handles_xfo_multi_csp_hsts_referrer_and_permissions():
    findings = evaluate_security_headers(
        {
            "Strict-Transport-Security": 'max-age="31536000"; includeSubDomains',
            "Content-Security-Policy": "script-src 'self' 'unsafe-inline', script-src 'self'",
            "X-Content-Type-Options": " nosniff ",
            "X-Frame-Options": "ALLOWALL",
            "Referrer-Policy": "strict-origin-when-cross-origin, unsafe-url",
            "Permissions-Policy": "ch-ua-full-version-list=*, sync-xhr=*",
        }
    )
    codes = {item["code"] for item in findings}
    assert "HSTS_MAX_AGE_SHORT" not in codes
    assert "HSTS_SUBDOMAINS_NOT_COVERED" not in codes
    assert "CSP_UNSAFE_INLINE_SCRIPT" not in codes
    assert "MISSING_NOSNIFF" not in codes
    assert "MISSING_FRAME_PROTECTION" in codes
    assert "REFERRER_POLICY_WEAK" in codes
    assert "PERMISSIONS_POLICY_WILDCARD" in codes

    digit_findings = evaluate_security_headers(
        {
            "Strict-Transport-Security": "max-age=31536000; x-includesubdomains-flag",
            "Content-Security-Policy": "default-src 'self', frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "unsafe-url, no-referrer",
            "Permissions-Policy": "web-2-feature=*",
        }
    )
    digit_codes = {item["code"] for item in digit_findings}
    assert "HSTS_SUBDOMAINS_NOT_COVERED" in digit_codes
    assert "MISSING_FRAME_PROTECTION" not in digit_codes
    assert "REFERRER_POLICY_WEAK" not in digit_codes
    assert "PERMISSIONS_POLICY_WILDCARD" in digit_codes


def test_controls_map_includes_unrestricted_csp_and_dns_posture_failed():
    controls = controls_for_findings(
        [
            {"code": "CSP_SCRIPT_POLICY_UNRESTRICTED"},
            {"code": "DNS_POSTURE_FAILED"},
        ]
    )
    by_id = {item["id"]: item for item in controls}
    assert "CSP_SCRIPT_POLICY_UNRESTRICTED" in by_id["SNT-WEB-01"]["matched_findings"]
    assert "DNS_POSTURE_FAILED" in by_id["SNT-EMAIL-01"]["matched_findings"]


def test_security_monitor_collapses_repeated_slashes_on_decoy_paths():
    signal = classify_security_response("//.env", 404)
    assert signal is not None
    assert signal["event_type"] == "security.honeypot_probe"


def test_secrets_scan_directory_ignores_ancestor_skipped_dir_names(tmp_path):
    target_dir = tmp_path / "dist" / "project"
    target_dir.mkdir(parents=True)
    secret_file = target_dir / "config.env"
    secret_file.write_text("AWS_ACCESS_KEY_ID=" + "AKIA" + "1234567890ABCDEF\n", encoding="utf-8")
    skipped_child = target_dir / "node_modules"
    skipped_child.mkdir()
    (skipped_child / "ignored.env").write_text(
        "AWS_ACCESS_KEY_ID=" + "AKIA" + "1234567890FEDCBA\n", encoding="utf-8"
    )
    findings = scan_directory(target_dir)
    assert len(findings) == 1


def test_risk_score_sanitizes_non_finite_floats():
    result = calculate_risk(
        [{"code": "A", "severity": "high", "confidence": math.nan}],
        context={"asset_criticality": math.inf},
    )
    assert math.isfinite(result["score"])
    assert 0 <= result["score"] <= 100
    assert result["level"] in {"low", "medium", "high", "critical"}
    assert result["explanation"]["asset_criticality_multiplier"] == 1.0


def test_request_body_limit_checks_all_duplicate_content_length_headers():
    called = False

    async def inner(scope, receive, send):
        nonlocal called
        called = True

    middleware = RequestBodySizeLimitMiddleware(inner, max_bytes=1024)
    messages = []

    async def send(msg):
        messages.append(msg)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    scope = {
        "type": "http",
        "path": "/api/v1/secrets/scan",
        "headers": [
            (b"content-length", b"4096"),
            (b"content-length", b"16"),
        ],
    }
    asyncio.run(middleware(scope, receive, send))
    assert called is False
    assert messages[0]["status"] == 413


def test_config_production_validation_reports_weak_legacy_key_once():
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            environment="production",
            api_key="short-key",
            database_url="postgresql+psycopg://sentinel_app:pass@db.example/sentinel?sslmode=require",
            redis_url="rediss://:pass@redis.example:6379/0",
            trusted_proxy_cidrs="10.0.0.0/8",
            cors_origins="https://console.example.com",
            allowed_domains="example.com",
        )
    message = str(exc_info.value)
    assert "bootstrap admin API key" not in message
    assert message.count("at least 32 characters") == 1


def test_audit_consecutive_calls_in_single_transaction_with_autoflush_disabled():
    eng = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(eng)
    session_factory = sessionmaker(bind=eng, autoflush=False)
    with session_factory() as db:
        first = record_audit_event(db, event_type="test.one", subject="s1")
        second = record_audit_event(db, event_type="test.two", subject="s2")
        db.commit()
        assert first.sequence_no == 1
        assert second.sequence_no == 2
        assert second.previous_hash == first.event_hash
        integrity = verify_audit_chain(db)
        assert integrity["integrity_valid"] is True


def test_retention_unlinks_assessment_jobs_before_deleting_pruned_assessments():
    eng = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(eng)
    session_factory = sessionmaker(bind=eng, autoflush=False)
    sample_result = {
        "target": "app.example.com",
        "status": "completed",
        "score": 0,
        "risk_level": "low",
        "findings": [],
        "evidence": {},
        "risk_explanation": {},
    }
    with session_factory() as db:
        db.add(
            Tenant(
                id=LEGACY_TENANT_ID,
                slug="legacy-installation",
                name="Legacy Installation",
                workspace_type="legacy",
                status="active",
            )
        )
        asset = Asset(
            hostname="app.example.com",
            name="Portal",
            owner="SecOps",
            authorization_expires_at=datetime.now(UTC) + timedelta(days=30),
            authorization_reference="CHG-1001",
        )
        db.add(asset)
        db.flush()
        first = add_assessment_result(db, sample_result, asset=asset, max_records=1)
        job = AssessmentJob(
            asset_id=asset.id,
            target="app.example.com",
            status="succeeded",
            available_at=datetime.now(UTC),
            assessment_id=first.id,
        )
        db.add(job)
        db.flush()
        second = add_assessment_result(db, sample_result, asset=asset, max_records=1)
        db.commit()
        db.refresh(job)
        assert job.assessment_id is None
        remaining = db.scalars(select(Assessment.id)).all()
        assert remaining == [second.id]


def test_worker_validate_job_asset_respects_explicit_none_override():
    eng = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(eng)
    session_factory = sessionmaker(bind=eng)
    with session_factory() as db:
        asset = Asset(
            hostname="app.example.com",
            name="Portal",
            owner="SecOps",
            authorization_expires_at=datetime.now(UTC) + timedelta(days=30),
            authorization_reference="CHG-1002",
        )
        db.add(asset)
        db.flush()
        job = SimpleNamespace(asset_id=asset.id, target="app.example.com")
        with pytest.raises(PermanentJobError, match="no longer available"):
            validate_job_asset(db, job, ["example.com"], asset_override=None)


def test_expired_lease_dead_letter_sets_default_last_error():
    eng = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(eng)
    session_factory = sessionmaker(bind=eng)
    with session_factory() as db:
        asset = Asset(
            hostname="app.example.com",
            name="Portal",
            owner="SecOps",
            authorization_expires_at=datetime.now(UTC) + timedelta(days=30),
            authorization_reference="CHG-1003",
        )
        db.add(asset)
        db.flush()
        job = enqueue_assessment_job(db, asset)
        job.max_attempts = 1
        db.commit()

        claimed = claim_next_job(db, "worker-1", lease_seconds=10)
        assert claimed is not None
        db.commit()

        dead_lettered = claim_next_job(
            db, "worker-2", now=datetime.now(UTC) + timedelta(seconds=60)
        )
        db.commit()
        assert dead_lettered is not None
        assert dead_lettered.status == "dead_letter"
        assert dead_lettered.last_error == "Worker lease expired after maximum attempts."


def test_webhook_validation_and_dns_pinning_reject_unsafe_targets(monkeypatch):
    from app.services.network_safety import UnsafeResolution
    from app.services.webhook import deliver_security_webhook, validate_webhook_url

    with pytest.raises(ValueError, match="HTTPS"):
        validate_webhook_url("http://hooks.example.com/alert")
    with pytest.raises(ValueError, match="HTTPS"):
        validate_webhook_url("https://user:pass@hooks.example.com/alert")
    with pytest.raises(ValueError, match="valid DNS hostname"):
        validate_webhook_url("https://127.0.0.1/alert")

    hostname, port, host_header, path_and_query = validate_webhook_url(
        "https://hooks.example.com:8443/v1/alert?env=prod"
    )
    assert (hostname, port, host_header, path_and_query) == (
        "hooks.example.com",
        8443,
        "hooks.example.com:8443",
        "/v1/alert?env=prod",
    )

    async def fake_unsafe_resolve(*_args, **_kwargs):
        raise UnsafeResolution("private address")

    monkeypatch.setattr(
        "app.services.webhook.assert_public_dns_resolution_async",
        fake_unsafe_resolve,
    )
    with pytest.raises(ValueError, match="unsafe address"):
        asyncio.run(
            deliver_security_webhook(
                "https://hooks.example.com/alert",
                "S" * 32,
                {"rule_id": "test"},
            )
        )


def test_expanded_secret_scanner_detects_and_redacts_new_token_types():
    from app.services.secrets import scan_text

    # Constructed dynamically to avoid embedding static token literals in source.
    samples = [
        ("EXPOSED_GITHUB_FINE_GRAINED_TOKEN", "github_" + "pat_" + ("a" * 36)),
        ("EXPOSED_AWS_SESSION_ACCESS_KEY", "ASIA" + ("1234" * 4)),
        ("EXPOSED_STRIPE_LIVE_KEY", "sk_" + "live_" + ("9aB" * 10)),
        ("EXPOSED_GOOGLE_API_KEY", "AI" + "za" + ("B" * 35)),
        ("EXPOSED_SENDGRID_API_KEY", "SG." + ("c" * 22) + "." + ("d" * 43)),
        ("EXPOSED_NPM_TOKEN", "npm_" + ("e" * 36)),
        ("EXPOSED_PYPI_TOKEN", "pypi-" + ("f" * 52)),
        ("EXPOSED_SUPABASE_ACCESS_TOKEN", "sbp_" + ("0a1b" * 10)),
    ]
    payload = "\n".join(f"KEY_{idx}={value}" for idx, (_code, value) in enumerate(samples))
    findings = scan_text(payload)
    by_code = {item["code"]: item for item in findings}
    for idx, (code, raw_value) in enumerate(samples, start=1):
        assert code in by_code
        assert by_code[code]["line"] == idx
        assert raw_value not in by_code[code]["evidence"]
        assert "[REDACTED]" in by_code[code]["evidence"]

    # Every new code maps to SNT-SECRET-01.
    controls = {item["id"]: item for item in controls_for_findings(findings)}
    for code, _ in samples:
        assert code in controls["SNT-SECRET-01"]["matched_findings"]


def test_sarif_export_produces_valid_2_1_0_structure():
    import json

    from app.services.exports import render_sarif

    assessment = SimpleNamespace(
        id="assess-123",
        target="app.example.com",
        created_at=datetime.now(UTC),
        findings=[
            {
                "code": "MISSING_HSTS",
                "title": "HSTS missing",
                "severity": "high",
                "category": "web-security",
                "description": "No HSTS header found.",
                "recommendation": "Add Strict-Transport-Security.",
            }
        ],
    )
    doc = json.loads(render_sarif([assessment], tool_version="0.7.0-pre"))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["semanticVersion"] == "0.7.0-pre"
    assert run["tool"]["driver"]["rules"][0]["id"] == "MISSING_HSTS"
    assert run["results"][0]["level"] == "error"
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "https://app.example.com/"
    )


def test_managed_api_key_last_used_update_is_throttled_without_row_lock():
    import hashlib
    from unittest.mock import patch

    from starlette.requests import Request

    from app.auth import require_api_key
    from app.models import ApiCredential

    eng = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(eng)
    session_factory = sessionmaker(bind=eng)
    raw_token = "T" * 48
    digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    with session_factory() as db:
        cred = ApiCredential(
            id="cred-1",
            label="svc",
            role="read_only",
            key_prefix="TTTTTTTT",
            key_hash=digest,
            created_by="admin",
        )
        db.add(cred)
        db.commit()

        scope = {
            "type": "http",
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/api/v1/overview",
            "raw_path": b"/api/v1/overview",
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
            "route": SimpleNamespace(path="/api/v1/overview"),
        }
        fake_settings = SimpleNamespace(configured_api_keys=[], configured_role_credentials=[])
        with patch("app.auth.get_settings", return_value=fake_settings):
            first_principal = require_api_key(Request(scope), raw_token, db)
            assert first_principal.role == "read_only"
            db.refresh(cred)
            first_seen = cred.last_used_at
            assert first_seen is not None

            # Second request immediately after should not rewrite last_used_at.
            second_principal = require_api_key(Request(scope), raw_token, db)
            assert second_principal.credential_id == "cred-1"
            db.refresh(cred)
            assert cred.last_used_at == first_seen


def test_security_headers_flags_cors_wildcard_credentials_and_cookie_attributes():
    from app.services.controls import controls_for_findings
    from app.services.security_headers import evaluate_security_headers

    base_headers = {
        "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
        "permissions-policy": "geolocation=()",
        "access-control-allow-origin": "*",
        "access-control-allow-credentials": "true",
    }
    opaque_value = "opaque-session-marker-never-echoed"
    findings = evaluate_security_headers(
        base_headers,
        set_cookies=[
            f"sid={opaque_value}; Path=/; SameSite=Lax",
            "ok=1; Secure; HttpOnly; SameSite=Strict",
        ],
    )
    codes = {item["code"] for item in findings}
    assert "CORS_WILDCARD_WITH_CREDENTIALS" in codes
    assert "COOKIE_MISSING_SECURE_FLAG" in codes
    assert "COOKIE_MISSING_HTTPONLY_FLAG" in codes
    # Cookie secret values must never appear in findings.
    serialized = str(findings)
    assert opaque_value not in serialized

    # Wildcard CORS without credentials should not emit the high-severity CORS finding.
    wildcard_only = dict(base_headers)
    wildcard_only.pop("access-control-allow-credentials")
    safe_findings = evaluate_security_headers(
        wildcard_only,
        set_cookies=["sid=val; Secure; HttpOnly; SameSite=Lax"],
    )
    safe_codes = {item["code"] for item in safe_findings}
    assert "CORS_WILDCARD_WITH_CREDENTIALS" not in safe_codes
    assert "COOKIE_MISSING_SECURE_FLAG" not in safe_codes
    assert "COOKIE_MISSING_HTTPONLY_FLAG" not in safe_codes

    # Verify SNT-WEB-01 & SNT-TLS-01 control mappings include all new Phase 3 codes.
    mapped = controls_for_findings(
        findings
        + [
            {
                "code": "TLS_CERT_EXPIRED",
                "title": "Expired TLS certificate",
                "severity": "critical",
                "category": "tls",
            }
        ]
    )
    by_id = {ctrl["id"]: ctrl for ctrl in mapped}
    assert "CORS_WILDCARD_WITH_CREDENTIALS" in by_id["SNT-WEB-01"]["matched_findings"]
    assert "COOKIE_MISSING_SECURE_FLAG" in by_id["SNT-WEB-01"]["matched_findings"]
    assert "COOKIE_MISSING_HTTPONLY_FLAG" in by_id["SNT-WEB-01"]["matched_findings"]
    assert "TLS_CERT_EXPIRED" in by_id["SNT-TLS-01"]["matched_findings"]


def test_markdown_and_json_report_renderers_produce_structured_output():
    import json

    from app.services.exports import render_json_report, render_markdown_report

    sample = SimpleNamespace(
        id="assess-1234567890",
        target="portal.example.com",
        score=42,
        risk_level="medium",
        created_at=datetime.now(UTC),
        findings=[
            {
                "code": "MISSING_HSTS",
                "title": "Missing HSTS header",
                "severity": "medium",
                "category": "web-security",
                "description": "HSTS was absent.",
                "recommendation": "Enable Strict-Transport-Security.",
            }
        ],
        evidence={
            "tls": {
                "protocol": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "cipher_bits": 256,
                "subject_cn": "portal.example.com",
                "issuer_cn": "Example CA",
                "days_remaining": 60,
            },
            "web": {
                "status_code": 200,
                "connected_address": "93.184.216.34",
                "observed_headers": {"x-content-type-options": "nosniff"},
                "cookie_count": 1,
            },
            "dns": {"spf": ["v=spf1 -all"], "dmarc": ["v=DMARC1; p=reject"], "caa": [], "mx": []},
        },
        risk_explanation={"summary": "Moderate web header exposure."},
    )
    rems = [
        SimpleNamespace(
            id="rem-1",
            finding_code="MISSING_HSTS",
            title="Missing HSTS header",
            severity="medium",
            status="open",
            assignee="SecOps",
            due_at=None,
            notes="Planned for sprint 12",
        )
    ]
    md = render_markdown_report(sample, remediations=rems, tool_version="0.7.0-pre")
    assert "portal.example.com" in md
    assert "MISSING_HSTS" in md
    assert "TLSv1.3" in md
    assert "SecOps" in md

    raw_json = render_json_report(sample, remediations=rems, tool_version="0.7.0-pre")
    parsed = json.loads(raw_json)
    assert parsed["schema"] == "sentinel.assessment.report.v1"
    assert parsed["assessment"]["target"] == "portal.example.com"
    assert parsed["assessment"]["score"] == 42
    assert len(parsed["assessment"]["findings"]) == 1
    assert len(parsed["remediations"]) == 1


def test_posture_flags_expired_tls_certificate_as_critical():
    import asyncio
    from unittest.mock import AsyncMock, patch

    from app.services.posture import assess_domain

    fake_dns = {
        "complete": True,
        "spf": True,
        "spf_record_count": 1,
        "dmarc": True,
        "dmarc_policy": "reject",
        "caa": True,
        "caa_source": "expired.example.com",
        "mx": True,
        "mta_sts": True,
        "tls_rpt": True,
    }
    fake_web = {
        "status_code": 200,
        "http_version": "HTTP/1.1",
        "connected_address": "93.184.216.34",
        "headers": {
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "content-security-policy": "default-src 'self'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "no-referrer",
            "permissions-policy": "geolocation=()",
        },
        "observed_headers": {"x-content-type-options": "nosniff"},
        "set_cookies": [],
        "cookie_count": 0,
        "tls": {
            "protocol": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "cipher_bits": 256,
            "subject_cn": "expired.example.com",
            "issuer_cn": "Example CA",
            "san_count": 1,
            "certificate_expires_at": "2020-01-01T00:00:00+00:00",
            "certificate_days_remaining": -10,
        },
    }

    async def _run():
        with (
            patch(
                "app.services.network_safety.assert_public_dns_resolution_async",
                new=AsyncMock(return_value=["93.184.216.34"]),
            ),
            patch(
                "app.services.posture.inspect_https_endpoint",
                new=AsyncMock(return_value=fake_web),
            ),
            patch("app.services.posture.inspect_dns_posture", return_value=(fake_dns, [])),
        ):
            return await assess_domain(
                "expired.example.com",
                allowed_domains=["example.com"],
                timeout=3.0,
            )

    result = asyncio.run(_run())
    expired = [f for f in result["findings"] if f["code"] == "TLS_CERT_EXPIRED"]
    assert len(expired) == 1
    assert expired[0]["severity"] == "critical"
    assert result["evidence"]["web"]["observed_headers"] == {"x-content-type-options": "nosniff"}
    assert result["evidence"]["web"]["cookie_count"] == 0


def test_https_probe_sanitizes_headers_and_separates_set_cookies():
    from app.services.https_probe import _parse_response_headers, _sanitize_observed_headers

    raw = (
        b"HTTP/1.1 200 OK\r\n"
        b"Strict-Transport-Security: max-age=31536000\r\n"
        b"X-Content-Type-Options: nosniff\r\n"
        b"Authorization: Bearer should-never-be-kept\r\n"
        b"X-Internal-Secret: confidential\r\n"
        b"Set-Cookie: sid=opaque1; Path=/; HttpOnly\r\n"
        b"Set-Cookie: pref=dark; Secure; SameSite=Lax\r\n"
        b"\r\n"
    )
    status_code, http_version, headers, set_cookies = _parse_response_headers(raw)
    assert status_code == 200
    assert http_version == "HTTP/1.1"
    assert len(set_cookies) == 2
    assert "set-cookie" not in headers
    observed = _sanitize_observed_headers(headers)
    assert observed == {
        "strict-transport-security": "max-age=31536000",
        "x-content-type-options": "nosniff",
    }
    assert "authorization" not in observed
    assert "x-internal-secret" not in observed


def test_cookie_samesite_rule_and_portfolio_prometheus_renderers():
    from app.services.controls import controls_for_findings
    from app.services.exports import render_portfolio_markdown_report, render_prometheus_metrics
    from app.services.security_headers import evaluate_security_headers

    strict_headers = {
        "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
        "permissions-policy": "geolocation=()",
    }
    missing = evaluate_security_headers(
        strict_headers, set_cookies=["sid=secret-val-do-not-leak; Secure; HttpOnly"]
    )
    assert [f["code"] for f in missing] == ["COOKIE_MISSING_SAMESITE"]
    assert "secret-val-do-not-leak" not in str(missing)

    valid = evaluate_security_headers(
        strict_headers, set_cookies=["sid=val; Secure; HttpOnly; SameSite=Strict"]
    )
    assert valid == []

    mapped = {c["id"]: c for c in controls_for_findings(missing)}
    assert "COOKIE_MISSING_SAMESITE" in mapped["SNT-WEB-01"]["matched_findings"]

    now = datetime.now(UTC)
    portfolio = render_portfolio_markdown_report(
        assets=[
            SimpleNamespace(
                hostname="a.example.com",
                owner="SecOps",
                environment="production",
                status="active",
                authorization_expires_at=now + timedelta(days=5),
            )
        ],
        assessments=[
            SimpleNamespace(
                target="a.example.com",
                score=64,
                risk_level="moderate",
                findings=[{"code": "MISSING_CSP", "severity": "medium"}],
                created_at=now,
            )
        ],
        remediations=[
            SimpleNamespace(
                finding_code="MISSING_CSP",
                severity="medium",
                assignee="AppSec",
                status="open",
                due_at=now - timedelta(days=2),
            )
        ],
        controls=[
            {
                "id": "SNT-WEB-01",
                "family": "Secure configuration",
                "title": "Headers",
                "status": "attention",
                "matched_findings": ["MISSING_CSP"],
            }
        ],
        audit_integrity={"integrity_valid": True, "sealed_events": 12, "total_events": 12},
        tool_version="0.7.0-pre",
    )
    assert "SENTINEL Executive Portfolio Security Briefing" in portfolio
    assert "a.example.com" in portfolio
    assert "EXPIRING SOON" in portfolio
    assert "Overdue Remediation Tasks" in portfolio

    prom = render_prometheus_metrics(
        version="0.7.0-pre",
        environment="test",
        db_latency_ms=1.25,
        migrations_synced=True,
        asset_counts={"active": 3, "paused": 1},
        expired_active_assets=0,
        expiring_assets_14d=1,
        assessments_total=5,
        average_risk_score=32.5,
        severity_counts={"high": 2, "medium": 4},
        remediation_counts={"open": 2, "resolved": 3},
        overdue_remediations=1,
        job_counts={"queued": 1, "succeeded": 4},
        active_credentials=2,
        expiring_credentials_14d=0,
        security_events_24h=7,
        audit_chain_valid=True,
        audit_events_total=19,
    )
    assert 'sentinel_info{version="0.7.0-pre",environment="test"} 1' in prom
    assert 'sentinel_assets_total{status="active"} 3' in prom
    assert "sentinel_security_events_24h_total 7" in prom
    assert "sentinel_audit_chain_valid 1" in prom
