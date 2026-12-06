import atexit
import hashlib
import importlib
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

os.environ["SENTINEL_API_KEY"] = "S" * 40
os.environ["SENTINEL_ALLOWED_DOMAINS"] = "example.com"
os.environ["SENTINEL_DATABASE_URL"] = f"sqlite:///./sentinel_api_tests_{uuid4().hex}.db"
os.environ["SENTINEL_CORS_ORIGINS"] = "http://localhost:5173"

from fastapi.testclient import TestClient

from app.auth import PUBLIC_API_ROUTES, ROUTE_PERMISSIONS, require_api_key
from app.database import SessionLocal, engine
from app.main import _persist_assessment, app, settings
from app.models import ApiCredential, Assessment, AssessmentJob, RemediationTask

_TEST_DB_PATH = Path(os.environ["SENTINEL_DATABASE_URL"].removeprefix("sqlite:///")).resolve()


def _cleanup_test_db() -> None:
    engine.dispose()
    for suffix in ("", "-journal", "-wal", "-shm"):
        candidate = Path(f"{_TEST_DB_PATH}{suffix}")
        if candidate.exists():
            candidate.unlink(missing_ok=True)


atexit.register(_cleanup_test_db)

API_HEADERS = {"X-API-Key": "S" * 40}


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


def _asset_payload(hostname="app.example.com"):
    return {
        "hostname": hostname,
        "name": "Customer Portal",
        "owner": "Platform Security",
        "environment": "production",
        "criticality": 1.4,
        "authorization_expires_at": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
        "authorization_reference": "CHANGE-SEC-2048",
        "tags": ["internet-facing", "tier-1"],
    }


def test_health_endpoint_is_public_and_returns_security_headers(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["version"] == "0.7.0-pre"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert len(response.headers["x-request-id"]) == 32


def test_readiness_endpoint_checks_database_connection(client):
    response = client.get("/readyz")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "database": "reachable"}


def test_protected_config_rejects_missing_api_key(client):
    response = client.get("/api/v1/config")
    assert response.status_code == 401


def test_public_plan_catalog_is_available_without_an_api_key(client):
    response = client.get("/api/v1/plans?workspace_type=personal")
    assert response.status_code == 200
    payload = response.json()
    assert payload["billing_enabled"] is False
    assert payload["checkout_enabled"] is False
    assert payload["default_plan_code"] == "free_early_access"
    assert all(plan["purchasable"] is False for plan in payload["plans"])


def test_repeated_api_auth_failures_emit_one_brute_force_signal(monkeypatch):
    monkeypatch.setattr(settings, "auth_failure_threshold", 3)
    monkeypatch.setattr(settings, "auth_failure_window_seconds", 300)
    with TestClient(app, client=("192.0.2.99", 43123)) as isolated_client:
        for index in range(3):
            response = isolated_client.get(
                "/api/v1/config",
                headers={"X-API-Key": f"invalid-test-key-{index}"},
            )
            assert response.status_code == 401

        events = isolated_client.get("/api/v1/security/events", headers=API_HEADERS)
        assert events.status_code == 200
        brute_force = [
            item
            for item in events.json()
            if item["event_type"] == "security.brute_force_detected"
            and item["source_ip"] == "192.0.2.99"
        ]
        assert len(brute_force) == 1
        assert brute_force[0]["severity"] == "critical"
        assert brute_force[0]["details"]["failure_count"] == 3
        assert "invalid-test-key" not in str(brute_force[0])


def test_api_rejects_oversized_body_before_json_validation(client):
    response = client.post(
        "/api/v1/secrets/scan",
        content=b"x" * 524_289,
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413
    assert "configured API size limit" in response.json()["detail"]


def test_honeypot_probe_is_audited_without_query_string_or_secret(client):
    response = client.get("/.env?token=never-store-this-query-secret")
    assert response.status_code == 404

    listed = client.get("/api/v1/security/events", headers=API_HEADERS)
    assert listed.status_code == 200
    event = next(
        item
        for item in listed.json()
        if item["event_type"] == "security.honeypot_probe"
        and item["details"].get("rule_id") == "sensitive_file_probe"
    )
    assert event["details"]["path"] == "/.env"
    assert event["severity"] == "high"
    assert "never-store-this-query-secret" not in str(event)


def test_protected_config_returns_security_features(client):
    response = client.get("/api/v1/config", headers=API_HEADERS)
    assert response.status_code == 200
    assert response.json()["authorized_domains"] == ["example.com"]
    assert "dns-pinned-https-headers" in response.json()["features"]
    assert "asset-inventory" in response.json()["features"]


def test_assessment_rejects_target_outside_scope_before_network_access(client):
    response = client.post(
        "/api/v1/assessments",
        headers=API_HEADERS,
        json={"domain": "outside.invalid"},
    )
    assert response.status_code == 403
    assert "authorized domain scope" in response.json()["detail"]


def test_asset_registry_requires_allowlisted_hostname_and_time_bounded_authorization(client):
    outside = client.post(
        "/api/v1/assets", headers=API_HEADERS, json=_asset_payload("outside.invalid")
    )
    assert outside.status_code == 403

    expired = _asset_payload()
    expired["authorization_expires_at"] = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    rejected = client.post("/api/v1/assets", headers=API_HEADERS, json=expired)
    assert rejected.status_code == 422

    created = client.post("/api/v1/assets", headers=API_HEADERS, json=_asset_payload())
    assert created.status_code == 201
    asset = created.json()
    assert asset["hostname"] == "app.example.com"
    assert asset["criticality"] == 1.4
    assert asset["authorization_reference"] == "CHANGE-SEC-2048"

    duplicate = client.post("/api/v1/assets", headers=API_HEADERS, json=_asset_payload())
    assert duplicate.status_code == 409

    listed = client.get("/api/v1/assets", headers=API_HEADERS)
    assert listed.status_code == 200
    assert any(item["id"] == asset["id"] for item in listed.json())


def test_registered_asset_assessment_uses_criticality_and_records_asset_link(client, monkeypatch):
    created = client.post(
        "/api/v1/assets", headers=API_HEADERS, json=_asset_payload("api.example.com")
    )
    assert created.status_code == 201
    asset = created.json()

    async def fake_assess_domain(domain, allowed_domains, timeout=8.0, context=None):
        assert domain == "api.example.com"
        assert context["asset_criticality"] == 1.4
        return {
            "target": domain,
            "status": "completed",
            "score": 55,
            "risk_level": "moderate",
            "counts": {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0},
            "risk_explanation": {
                "model": "sentinel-exponential-v2",
                "unique_findings": 1,
                "drivers": [],
            },
            "findings": [
                {
                    "code": "MISSING_CSP",
                    "title": "Content Security Policy is not present",
                    "severity": "medium",
                    "category": "web-security",
                    "description": "No CSP header.",
                    "recommendation": "Deploy a restrictive CSP.",
                }
            ],
            "evidence": {"web": {}, "tls": {}, "dns": {}, "assessment_context": context},
        }

    monkeypatch.setattr("app.main.assess_domain", fake_assess_domain)
    response = client.post(f"/api/v1/assets/{asset['id']}/assessments", headers=API_HEADERS)
    assert response.status_code == 200
    assert response.json()["asset_id"] == asset["id"]
    assert response.json()["target"] == "api.example.com"


def test_remediation_workflow_requires_real_finding_and_tracks_status(client):
    db = SessionLocal()
    try:
        assessment = Assessment(
            target="app.example.com",
            status="completed",
            score=45,
            risk_level="moderate",
            findings=[
                {
                    "code": "MISSING_CSP",
                    "title": "Content Security Policy is not present",
                    "severity": "medium",
                    "category": "web-security",
                    "description": "No CSP header.",
                    "recommendation": "Deploy a restrictive CSP.",
                }
            ],
            evidence={},
        )
        db.add(assessment)
        db.commit()
        assessment_id = assessment.id
    finally:
        db.close()

    invalid = client.post(
        "/api/v1/remediations",
        headers=API_HEADERS,
        json={"assessment_id": assessment_id, "finding_code": "NOT_A_REAL_FINDING"},
    )
    assert invalid.status_code == 404

    created = client.post(
        "/api/v1/remediations",
        headers=API_HEADERS,
        json={
            "assessment_id": assessment_id,
            "finding_code": "MISSING_CSP",
            "assignee": "Web Platform",
            "notes": "Create report-only policy, then enforce after validation.",
        },
    )
    assert created.status_code == 201
    task = created.json()
    assert task["status"] == "open"
    assert task["severity"] == "medium"

    updated = client.patch(
        f"/api/v1/remediations/{task['id']}",
        headers=API_HEADERS,
        json={"status": "in_progress", "assignee": "AppSec"},
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "in_progress"
    assert updated.json()["assignee"] == "AppSec"


def test_audit_hash_chain_and_control_mapping_are_exposed(client):
    integrity = client.get("/api/v1/audit/integrity", headers=API_HEADERS)
    assert integrity.status_code == 200
    assert integrity.json()["integrity_valid"] is True
    assert integrity.json()["sealed_events"] >= 1

    controls = client.get("/api/v1/controls", headers=API_HEADERS)
    assert controls.status_code == 200
    assert len(controls.json()["controls"]) >= 4
    web = next(item for item in controls.json()["controls"] if item["id"] == "SNT-WEB-01")
    assert "MISSING_CSP" in web["matched_findings"]


def test_secret_scanner_api_redacts_values_and_never_persists_source(client):
    token = "ghp_" + "A" * 35
    response = client.post(
        "/api/v1/secrets/scan",
        headers=API_HEADERS,
        json={"content": f"SECRET_TOKEN={token}"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["source_persisted"] is False
    assert payload["finding_count"] == 1
    assert token not in response.text
    assert "[REDACTED]" in response.text

    events = client.get("/api/v1/audit?limit=20", headers=API_HEADERS).json()
    event = next(item for item in events if item["event_type"] == "secrets.scan")
    assert token not in event["details"]
    assert "source_persisted=false" in event["details"]


def test_authenticated_csv_exports_are_bounded_and_audited(client):
    response = client.get("/api/v1/exports/assets.csv", headers=API_HEADERS)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert 'attachment; filename="sentinel-assets.csv"' in response.headers["content-disposition"]
    assert "hostname" in response.text
    events = client.get("/api/v1/audit?limit=20", headers=API_HEADERS).json()
    assert any(item["event_type"] == "data.exported" for item in events)


def test_csv_export_rejects_unknown_dataset_and_missing_key(client):
    unknown = client.get("/api/v1/exports/arbitrary.csv", headers=API_HEADERS)
    assert unknown.status_code == 404
    denied = client.get("/api/v1/exports/assets.csv")
    assert denied.status_code == 401


def test_assessment_retention_preserves_records_referenced_by_remediation(client):
    db = SessionLocal()
    try:
        old_assessment = Assessment(
            target=f"retained-{uuid4().hex[:8]}.example.com",
            status="completed",
            score=72,
            risk_level="high",
            findings=[
                {
                    "code": "MISSING_CSP",
                    "title": "Content Security Policy is not present",
                    "severity": "medium",
                    "category": "web-security",
                    "description": "No CSP header.",
                    "recommendation": "Deploy a restrictive CSP.",
                }
            ],
            evidence={},
        )
        db.add(old_assessment)
        db.flush()
        task = RemediationTask(
            assessment_id=old_assessment.id,
            finding_code="MISSING_CSP",
            title="Content Security Policy is not present",
            severity="medium",
            assignee="AppSec",
            status="in_progress",
            notes="Preserve this operational record.",
        )
        db.add(task)
        db.commit()
        assessment_id = old_assessment.id
        task_id = task.id

        previous_limit = settings.max_assessment_records
        settings.max_assessment_records = 1
        try:
            _persist_assessment(
                db,
                {
                    "target": "new.example.com",
                    "status": "completed",
                    "score": 5,
                    "risk_level": "low",
                    "findings": [],
                    "evidence": {},
                    "risk_explanation": {"model": "sentinel-exponential-v2", "drivers": []},
                },
            )
        finally:
            settings.max_assessment_records = previous_limit

        assert db.get(Assessment, assessment_id) is not None
        assert db.get(RemediationTask, task_id) is not None
    finally:
        db.close()


def test_assessment_job_api_is_idempotent_and_exposes_lifecycle(client):
    asset_response = client.post(
        "/api/v1/assets",
        headers=API_HEADERS,
        json=_asset_payload("jobs.example.com"),
    )
    assert asset_response.status_code == 201
    asset_id = asset_response.json()["id"]
    headers = {**API_HEADERS, "Idempotency-Key": "job-request-2026-0001"}

    created = client.post(
        "/api/v1/assessment-jobs",
        headers=headers,
        json={"asset_id": asset_id},
    )
    assert created.status_code == 202
    job = created.json()
    assert job["status"] == "queued"
    assert job["asset_id"] == asset_id
    assert job["target"] == "jobs.example.com"
    assert job["attempts"] == 0
    assert "idempotency_key_hash" not in job

    repeated = client.post(
        "/api/v1/assessment-jobs",
        headers=headers,
        json={"asset_id": asset_id},
    )
    assert repeated.status_code == 200
    assert repeated.json()["id"] == job["id"]

    listed = client.get("/api/v1/assessment-jobs?status=queued", headers=API_HEADERS)
    assert listed.status_code == 200
    assert sum(item["id"] == job["id"] for item in listed.json()) == 1

    detail = client.get(f"/api/v1/assessment-jobs/{job['id']}", headers=API_HEADERS)
    assert detail.status_code == 200
    assert detail.json()["target"] == "jobs.example.com"

    events = client.get("/api/v1/audit?limit=50", headers=API_HEADERS).json()
    matching = [
        item
        for item in events
        if item["event_type"] == "assessment.job.queued"
        and f"job_id={job['id']}" in item["details"]
    ]
    assert len(matching) == 1


def test_assessment_job_api_rejects_unknown_and_unauthorized_assets(client):
    missing = client.post(
        "/api/v1/assessment-jobs",
        headers=API_HEADERS,
        json={"asset_id": "00000000-0000-0000-0000-000000000000"},
    )
    assert missing.status_code == 404

    created = client.post(
        "/api/v1/assets",
        headers=API_HEADERS,
        json=_asset_payload("paused-jobs.example.com"),
    )
    assert created.status_code == 201
    asset_id = created.json()["id"]
    paused = client.patch(
        f"/api/v1/assets/{asset_id}",
        headers=API_HEADERS,
        json={"status": "paused"},
    )
    assert paused.status_code == 200

    rejected = client.post(
        "/api/v1/assessment-jobs",
        headers=API_HEADERS,
        json={"asset_id": asset_id},
    )
    assert rejected.status_code == 409

    denied = client.post(
        "/api/v1/assessment-jobs",
        json={"asset_id": asset_id},
    )
    assert denied.status_code == 401


def test_assessment_job_api_validates_schedule_and_idempotency_header(client):
    created = client.post(
        "/api/v1/assets",
        headers=API_HEADERS,
        json=_asset_payload("scheduled-jobs.example.com"),
    )
    assert created.status_code == 201
    asset_id = created.json()["id"]

    naive = client.post(
        "/api/v1/assessment-jobs",
        headers=API_HEADERS,
        json={"asset_id": asset_id, "scheduled_for": "2026-11-07T12:00:00"},
    )
    assert naive.status_code == 422

    too_far = client.post(
        "/api/v1/assessment-jobs",
        headers=API_HEADERS,
        json={
            "asset_id": asset_id,
            "scheduled_for": (datetime.now(UTC) + timedelta(days=31)).isoformat(),
        },
    )
    assert too_far.status_code == 422

    invalid_key = client.post(
        "/api/v1/assessment-jobs",
        headers={**API_HEADERS, "Idempotency-Key": "bad"},
        json={"asset_id": asset_id},
    )
    assert invalid_key.status_code == 422


def test_assessment_job_api_cancels_queued_job_and_rejects_retry(client):
    created = client.post(
        "/api/v1/assets",
        headers=API_HEADERS,
        json=_asset_payload("cancel-jobs.example.com"),
    )
    assert created.status_code == 201
    job = client.post(
        "/api/v1/assessment-jobs",
        headers=API_HEADERS,
        json={"asset_id": created.json()["id"]},
    )
    assert job.status_code == 202

    cancelled = client.post(
        f"/api/v1/assessment-jobs/{job.json()['id']}/cancel",
        headers=API_HEADERS,
    )
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"

    retry = client.post(
        f"/api/v1/assessment-jobs/{job.json()['id']}/retry",
        headers=API_HEADERS,
    )
    assert retry.status_code == 409


def test_role_scoped_environment_credentials_enforce_route_permissions(client, monkeypatch):
    analyst_key = "A" * 40
    monkeypatch.setattr(
        settings,
        "api_credentials_json",
        json.dumps([{"id": "analyst-ci", "key": analyst_key, "role": "analyst"}]),
    )
    analyst_headers = {"X-API-Key": analyst_key}

    identity = client.get("/api/v1/me", headers=analyst_headers)
    assert identity.status_code == 200
    assert identity.json()["role"] == "analyst"
    assert identity.json()["credential_source"] == "environment"

    assets = client.get("/api/v1/assets", headers=analyst_headers)
    assert assets.status_code == 200

    denied_write = client.post(
        "/api/v1/assets",
        headers=analyst_headers,
        json=_asset_payload("analyst-denied.example.com"),
    )
    assert denied_write.status_code == 403

    denied_admin = client.get("/api/v1/credentials", headers=analyst_headers)
    assert denied_admin.status_code == 403


def test_managed_api_credential_is_hash_only_one_time_and_revocable(client):
    created = client.post(
        "/api/v1/credentials",
        headers=API_HEADERS,
        json={"label": "Read-only integration", "role": "read_only"},
    )
    assert created.status_code == 201
    assert created.headers["cache-control"] == "no-store"
    assert created.headers["pragma"] == "no-cache"

    payload = created.json()
    secret = payload["secret"]
    credential = payload["credential"]
    assert len(secret) >= 60
    assert credential["role"] == "read_only"
    assert credential["key_prefix"] == secret[:12]
    assert "key_hash" not in created.text

    db = SessionLocal()
    try:
        stored = db.get(ApiCredential, credential["id"])
        assert stored is not None
        assert stored.key_hash == hashlib.sha256(secret.encode("utf-8")).hexdigest()
        assert secret not in stored.key_hash
    finally:
        db.close()

    listed = client.get("/api/v1/credentials", headers=API_HEADERS)
    assert listed.status_code == 200
    listed_item = next(item for item in listed.json() if item["id"] == credential["id"])
    assert secret not in listed.text
    assert "key_hash" not in listed.text
    assert listed_item["role"] == "read_only"

    managed_headers = {"X-API-Key": secret}
    identity = client.get("/api/v1/me", headers=managed_headers)
    assert identity.status_code == 200
    assert identity.json()["credential_source"] == "database"
    assert identity.json()["credential_id"] == credential["id"]

    read_allowed = client.get("/api/v1/assets", headers=managed_headers)
    assert read_allowed.status_code == 200
    write_denied = client.post(
        "/api/v1/assets",
        headers=managed_headers,
        json=_asset_payload("managed-readonly-denied.example.com"),
    )
    assert write_denied.status_code == 403

    db = SessionLocal()
    try:
        stored = db.get(ApiCredential, credential["id"])
        assert stored.last_used_at is not None
    finally:
        db.close()

    revoked = client.post(
        f"/api/v1/credentials/{credential['id']}/revoke",
        headers=API_HEADERS,
    )
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "revoked"

    rejected = client.get("/api/v1/me", headers=managed_headers)
    assert rejected.status_code == 401

    events = client.get("/api/v1/audit?limit=50", headers=API_HEADERS).json()
    related = [event for event in events if credential["id"] in event["details"]]
    assert any(event["event_type"] == "api_credential.created" for event in related)
    assert any(event["event_type"] == "api_credential.revoked" for event in related)
    assert all(secret not in event["details"] for event in events)


def test_managed_admin_credential_cannot_revoke_itself(client):
    created = client.post(
        "/api/v1/credentials",
        headers=API_HEADERS,
        json={"label": "Break-glass admin", "role": "admin"},
    )
    assert created.status_code == 201
    credential = created.json()["credential"]
    managed_headers = {"X-API-Key": created.json()["secret"]}

    self_revoke = client.post(
        f"/api/v1/credentials/{credential['id']}/revoke",
        headers=managed_headers,
    )
    assert self_revoke.status_code == 409

    admin_revoke = client.post(
        f"/api/v1/credentials/{credential['id']}/revoke",
        headers=API_HEADERS,
    )
    assert admin_revoke.status_code == 200

    revoked_key = client.get("/api/v1/me", headers=managed_headers)
    assert revoked_key.status_code == 401


def test_every_versioned_api_route_has_explicit_authentication_and_permission_policy():
    for route in app.routes:
        route_path = getattr(route, "path", "")
        if not route_path.startswith("/api/v1/"):
            continue
        for method in route.methods or set():
            if (method, route_path) in PUBLIC_API_ROUTES:
                assert method == "GET", (
                    f"Public API routes must be read-only: {method} {route_path}"
                )
                assert not any(
                    dependency.call is require_api_key
                    for dependency in route.dependant.dependencies
                ), f"Public API route unexpectedly requires an API key: {route_path}"
                continue
            assert any(
                dependency.call is require_api_key for dependency in route.dependant.dependencies
            ), f"Missing authentication dependency: {route_path}"
            assert (method, route_path) in ROUTE_PERMISSIONS, (
                f"Missing role permission mapping: {method} {route_path}"
            )


def test_managed_credential_expiry_blocks_authentication(client):
    created = client.post(
        "/api/v1/credentials",
        headers=API_HEADERS,
        json={"label": "Short lived monitor", "role": "read_only"},
    )
    assert created.status_code == 201
    payload = created.json()
    key = payload["secret"]
    credential_id = payload["credential"]["id"]

    db = SessionLocal()
    try:
        stored = db.get(ApiCredential, credential_id)
        stored.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        db.commit()
    finally:
        db.close()

    rejected = client.get("/api/v1/me", headers={"X-API-Key": key})
    assert rejected.status_code == 401


def test_cors_preflight_allows_assessment_idempotency_key(client):
    response = client.options(
        "/api/v1/assessment-jobs",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,x-api-key,idempotency-key",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
    allowed_headers = response.headers["access-control-allow-headers"].lower()
    assert "x-api-key" in allowed_headers
    assert "idempotency-key" in allowed_headers


def test_assessment_job_creation_uses_a_dedicated_per_key_rate_limit(client, monkeypatch):
    class QueueRateLimiter:
        def __init__(self):
            self.keys = []

        async def check(self, key, limit, window_seconds):
            self.keys.append((key, limit, window_seconds))
            if key.startswith("sentinel:rate:assessment-job:"):
                return SimpleNamespace(allowed=False, retry_after_seconds=19)
            return SimpleNamespace(allowed=True, retry_after_seconds=0)

    limiter = QueueRateLimiter()
    previous = getattr(app.state, "rate_limiter", None)
    app.state.rate_limiter = limiter
    try:
        response = client.post(
            "/api/v1/assessment-jobs",
            headers=API_HEADERS,
            json={"asset_id": "00000000-0000-0000-0000-000000000000"},
        )
    finally:
        app.state.rate_limiter = previous

    assert response.status_code == 429
    assert response.headers["retry-after"] == "19"
    queue_checks = [entry for entry in limiter.keys if ":assessment-job:" in entry[0]]
    assert len(queue_checks) == 1
    assert queue_checks[0][1] == settings.assessment_job_rate_limit_per_minute
    assert "S" * 40 not in queue_checks[0][0]


def test_assessment_job_queue_rejects_new_jobs_at_the_pending_capacity(client, monkeypatch):
    db = SessionLocal()
    try:
        pending_before = (
            db.query(AssessmentJob)
            .filter(AssessmentJob.status.in_(("queued", "running", "cancel_requested")))
            .count()
        )
    finally:
        db.close()

    monkeypatch.setattr(settings, "max_pending_assessment_jobs", pending_before + 1, raising=False)

    first_asset = client.post(
        "/api/v1/assets",
        headers=API_HEADERS,
        json=_asset_payload(f"capacity-a-{uuid4().hex[:8]}.example.com"),
    )
    second_asset = client.post(
        "/api/v1/assets",
        headers=API_HEADERS,
        json=_asset_payload(f"capacity-b-{uuid4().hex[:8]}.example.com"),
    )
    assert first_asset.status_code == 201
    assert second_asset.status_code == 201

    first_job = client.post(
        "/api/v1/assessment-jobs",
        headers=API_HEADERS,
        json={"asset_id": first_asset.json()["id"]},
    )
    assert first_job.status_code == 202

    rejected = client.post(
        "/api/v1/assessment-jobs",
        headers=API_HEADERS,
        json={"asset_id": second_asset.json()["id"]},
    )
    assert rejected.status_code == 429
    assert "queue is at capacity" in rejected.json()["detail"].lower()


def test_internal_worker_tick_runs_one_job_only_with_the_shared_secret(client, monkeypatch):
    worker = importlib.import_module("app.worker")
    main_module = importlib.import_module("app.main")
    calls = []

    async def process_one_job():
        calls.append("tick")
        return "opaque-job-id"

    monkeypatch.setattr(worker, "process_one_job", process_one_job, raising=False)
    monkeypatch.setattr(
        main_module,
        "settings",
        SimpleNamespace(
            environment="test",
            trusted_proxy_cidr_list=[],
            trust_cloudflare_ip_header=False,
            worker_tick_enabled=True,
            worker_tick_secret="T" * 40,
        ),
    )

    response = client.post(
        "/internal/worker/tick",
        headers={"X-Sentinel-Worker-Secret": "T" * 40},
        json={},
    )

    assert response.status_code == 200
    assert response.json() == {"processed": True}
    assert calls == ["tick"]


def test_internal_worker_tick_rejects_a_wrong_secret(client, monkeypatch):
    main_module = importlib.import_module("app.main")
    monkeypatch.setattr(
        main_module,
        "settings",
        SimpleNamespace(
            environment="test",
            trusted_proxy_cidr_list=[],
            trust_cloudflare_ip_header=False,
            worker_tick_enabled=True,
            worker_tick_secret="T" * 40,
        ),
    )

    response = client.post(
        "/internal/worker/tick",
        headers={"X-Sentinel-Worker-Secret": "W" * 40},
        json={},
    )

    assert response.status_code == 404


def test_patch_explicit_null_returns_422_and_blank_strings_rejected(client):
    created = client.post(
        "/api/v1/assets",
        headers=API_HEADERS,
        json=_asset_payload("nullcheck.example.com"),
    )
    assert created.status_code == 201
    asset_id = created.json()["id"]

    # Explicit null on non-nullable asset fields must return 422, not 500.
    bad_patch = client.patch(
        f"/api/v1/assets/{asset_id}",
        headers=API_HEADERS,
        json={"name": None},
    )
    assert bad_patch.status_code == 422

    # Whitespace-only strings must also be rejected with 422.
    blank_patch = client.patch(
        f"/api/v1/assets/{asset_id}",
        headers=API_HEADERS,
        json={"owner": "   "},
    )
    assert blank_patch.status_code == 422

    # Invalid tags on PATCH must be validated just like POST.
    bad_tags = client.patch(
        f"/api/v1/assets/{asset_id}",
        headers=API_HEADERS,
        json={"tags": ["   "]},
    )
    assert bad_tags.status_code == 422

    # Remediation PATCH rejects non-nullable nulls while keeping due_at=null valid.
    with SessionLocal() as db:
        assessment = _persist_assessment(
            db,
            {
                "target": "nullcheck.example.com",
                "status": "completed",
                "score": 40,
                "risk_level": "medium",
                "findings": [
                    {
                        "code": "MISSING_HSTS",
                        "title": "Missing HSTS",
                        "severity": "high",
                        "category": "web-security",
                        "description": "Missing HSTS",
                        "recommendation": "Enable HSTS",
                    }
                ],
                "evidence": {},
                "risk_explanation": {},
            },
            asset=db.get(
                importlib.import_module("app.models").Asset,
                asset_id,
            ),
        )
        assessment_id = assessment.id

    rem = client.post(
        "/api/v1/remediations",
        headers=API_HEADERS,
        json={
            "assessment_id": assessment_id,
            "finding_code": "MISSING_HSTS",
            "assignee": "SecOps",
            "due_at": (datetime.now(UTC) + timedelta(days=7)).isoformat(),
        },
    )
    assert rem.status_code == 201
    rem_id = rem.json()["id"]

    bad_rem = client.patch(
        f"/api/v1/remediations/{rem_id}",
        headers=API_HEADERS,
        json={"notes": None},
    )
    assert bad_rem.status_code == 422

    clear_due = client.patch(
        f"/api/v1/remediations/{rem_id}",
        headers=API_HEADERS,
        json={"due_at": None},
    )
    assert clear_due.status_code == 200
    assert clear_due.json()["due_at"] is None


def test_cors_headers_attached_to_413_and_expose_headers_configured(client):
    oversized = client.post(
        "/api/v1/secrets/scan",
        headers={
            **API_HEADERS,
            "Origin": "http://localhost:5173",
            "Content-Type": "application/json",
        },
        content=b"x" * (settings.max_request_body_bytes + 64),
    )
    assert oversized.status_code == 413
    assert oversized.headers.get("access-control-allow-origin") == "http://localhost:5173"
    exposed = (oversized.headers.get("access-control-expose-headers") or "").lower()
    assert "retry-after" in exposed
    assert "x-request-id" in exposed


def test_security_events_severity_filter_applies_before_limit(client):
    models = importlib.import_module("app.models")
    audit = importlib.import_module("app.services.audit")
    with SessionLocal() as db:
        audit.record_audit_event(
            db,
            event_type="security.brute_force_detected",
            subject="198.51.100.77",
            result="critical",
            details=json.dumps({"severity": "critical", "path": "/api/v1/assets"}),
        )
        for index in range(5):
            audit.record_audit_event(
                db,
                event_type="security.api_auth_failure",
                subject=f"198.51.100.{80 + index}",
                result="medium",
                details=json.dumps({"severity": "medium", "path": "/api/v1/assets"}),
            )
        db.commit()

    filtered = client.get(
        "/api/v1/security/events?severity=critical&limit=1",
        headers=API_HEADERS,
    )
    assert filtered.status_code == 200
    rows = filtered.json()
    assert len(rows) == 1
    assert rows[0]["severity"] == "critical"

    # Also verify legacy tenant row is seeded during non-production lifespan.
    with SessionLocal() as db:
        assert db.get(models.Tenant, models.LEGACY_TENANT_ID) is not None


def test_multiple_security_alerts_all_dispatched_via_background_tasks(client, monkeypatch):
    main_module = importlib.import_module("app.main")
    sent = []
    monkeypatch.setattr(
        main_module,
        "persist_security_evidence",
        lambda *_args, **_kwargs: [
            {"event_type": "security.api_auth_failure", "id": "1"},
            {"event_type": "security.brute_force_detected", "id": "2"},
        ],
    )
    monkeypatch.setattr(
        main_module,
        "_send_security_webhook",
        lambda url, secret, payload: sent.append(payload["id"]),
    )
    monkeypatch.setattr(
        main_module.settings, "security_alert_webhook_url", "https://hooks.example.com/alert"
    )
    monkeypatch.setattr(main_module.settings, "security_alert_webhook_secret", "W" * 32)

    response = client.get("/api/v1/assets", headers={"X-API-Key": "wrong-key"})
    assert response.status_code == 401
    assert sent == ["1", "2"]


def test_retry_assessment_job_enforces_queue_capacity(client, monkeypatch):
    jobs_route = importlib.import_module("app.routes.jobs")
    created = client.post(
        "/api/v1/assets",
        headers=API_HEADERS,
        json=_asset_payload("retrycap.example.com"),
    )
    assert created.status_code == 201
    asset_id = created.json()["id"]

    with SessionLocal() as db:
        now = datetime.now(UTC)
        failed_job = AssessmentJob(
            asset_id=asset_id,
            target="retrycap.example.com",
            status="failed",
            available_at=now,
            attempts=1,
            max_attempts=3,
        )
        db.add(failed_job)
        db.commit()
        failed_job_id = failed_job.id

    monkeypatch.setattr(jobs_route.settings, "max_pending_assessment_jobs", 0)
    response = client.post(
        f"/api/v1/assessment-jobs/{failed_job_id}/retry",
        headers=API_HEADERS,
    )
    assert response.status_code == 429
    assert "Retry-After" in response.headers


def test_asset_drift_and_sarif_and_security_csv_exports(client):
    asset_resp = client.post(
        "/api/v1/assets",
        headers=API_HEADERS,
        json=_asset_payload("drift.example.com"),
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.json()["id"]

    # No assessments yet -> has_baseline is False.
    empty_drift = client.get(f"/api/v1/assets/{asset_id}/drift", headers=API_HEADERS)
    assert empty_drift.status_code == 200
    assert empty_drift.json()["has_baseline"] is False

    models = importlib.import_module("app.models")
    with SessionLocal() as db:
        asset_obj = db.get(models.Asset, asset_id)
        first = _persist_assessment(
            db,
            {
                "target": "drift.example.com",
                "status": "completed",
                "score": 60,
                "risk_level": "high",
                "findings": [
                    {
                        "code": "MISSING_HSTS",
                        "title": "Missing HSTS",
                        "severity": "high",
                        "category": "web-security",
                        "description": "No HSTS header.",
                        "recommendation": "Enable HSTS.",
                    },
                    {
                        "code": "MISSING_CSP",
                        "title": "Missing CSP",
                        "severity": "medium",
                        "category": "web-security",
                        "description": "No CSP header.",
                        "recommendation": "Set CSP.",
                    },
                ],
                "evidence": {},
                "risk_explanation": {},
            },
            asset=asset_obj,
        )
        first.created_at = datetime.now(UTC) - timedelta(hours=2)
        db.commit()

        second = _persist_assessment(
            db,
            {
                "target": "drift.example.com",
                "status": "completed",
                "score": 35,
                "risk_level": "medium",
                "findings": [
                    {
                        "code": "MISSING_CSP",
                        "title": "Missing CSP",
                        "severity": "medium",
                        "category": "web-security",
                        "description": "No CSP header.",
                        "recommendation": "Set CSP.",
                    },
                    {
                        "code": "MISSING_NOSNIFF",
                        "title": "Missing nosniff",
                        "severity": "low",
                        "category": "web-security",
                        "description": "No nosniff header.",
                        "recommendation": "Add nosniff.",
                    },
                ],
                "evidence": {},
                "risk_explanation": {},
            },
            asset=asset_obj,
        )
        second_id = second.id

    drift = client.get(f"/api/v1/assets/{asset_id}/drift", headers=API_HEADERS)
    assert drift.status_code == 200
    body = drift.json()
    assert body["has_baseline"] is True
    assert body["score_delta"] == -25
    assert body["persisting_count"] == 1
    assert [item["code"] for item in body["new_findings"]] == ["MISSING_NOSNIFF"]
    assert [item["code"] for item in body["resolved_findings"]] == ["MISSING_HSTS"]

    # Single-assessment SARIF 2.1.0 export.
    single_sarif = client.get(f"/api/v1/assessments/{second_id}/sarif", headers=API_HEADERS)
    assert single_sarif.status_code == 200
    assert single_sarif.headers["content-type"].startswith("application/sarif+json")
    sarif_doc = single_sarif.json()
    assert sarif_doc["version"] == "2.1.0"
    assert len(sarif_doc["runs"][0]["results"]) == 2
    assert {r["ruleId"] for r in sarif_doc["runs"][0]["results"]} == {
        "MISSING_CSP",
        "MISSING_NOSNIFF",
    }

    # Global findings SARIF export.
    bulk_sarif = client.get("/api/v1/exports/findings.sarif?limit=10", headers=API_HEADERS)
    assert bulk_sarif.status_code == 200
    assert bulk_sarif.json()["version"] == "2.1.0"

    # Security telemetry CSV export.
    sec_csv = client.get("/api/v1/exports/security.csv", headers=API_HEADERS)
    assert sec_csv.status_code == 200
    assert sec_csv.headers["content-type"].startswith("text/csv")
    assert "event_type,severity,source_ip" in sec_csv.text

    # Enriched overview fields.
    ov = client.get("/api/v1/overview", headers=API_HEADERS)
    assert ov.status_code == 200
    ov_data = ov.json()
    assert set(ov_data["severity_counts"].keys()) == {"critical", "high", "medium", "low", "info"}
    assert "pending_job_count" in ov_data
    assert "dead_letter_job_count" in ov_data
    assert "expiring_authorization_count" in ov_data


def test_operational_lifecycle_reports_diagnostics_filters_and_deletions(client, monkeypatch):
    from app.models import AssessmentJob, Asset
    from app.services.assessment_store import add_assessment_result

    # 1. Create asset, assessment, remediation, and queued job.
    created_asset = client.post(
        "/api/v1/assets",
        headers=API_HEADERS,
        json={
            "hostname": "ops.example.com",
            "name": "Ops Portal",
            "owner": "SRE Team",
            "environment": "production",
            "criticality": 1.2,
            "authorization_expires_at": (datetime.now(UTC) + timedelta(days=45)).isoformat(),
            "authorization_reference": "CHG-OPS-100",
            "tags": ["tier-1", "public"],
        },
    )
    assert created_asset.status_code == 201
    asset_id = created_asset.json()["id"]

    with SessionLocal() as db:
        asset_obj = db.get(Asset, asset_id)
        assessment = add_assessment_result(
            db,
            {
                "target": "ops.example.com",
                "status": "completed",
                "score": 55,
                "risk_level": "medium",
                "findings": [
                    {
                        "code": "COOKIE_MISSING_SECURE_FLAG",
                        "title": "Cookie without Secure flag",
                        "severity": "medium",
                        "category": "web-security",
                        "description": "One Set-Cookie lacked Secure.",
                        "recommendation": "Add Secure attribute.",
                    }
                ],
                "evidence": {
                    "tls": {
                        "protocol": "TLSv1.3",
                        "cipher_bits": 256,
                        "certificate_days_remaining": 80,
                    },
                    "web": {
                        "status_code": 200,
                        "http_version": "HTTP/1.1",
                        "connected_address": "93.184.216.34",
                        "observed_headers": {"x-content-type-options": "nosniff"},
                        "cookie_count": 1,
                    },
                    "dns": {
                        "complete": True,
                        "spf": False,
                        "dmarc": False,
                        "caa": False,
                        "mx": False,
                    },
                },
                "risk_explanation": {"summary": "Cookie hardening needed."},
            },
            asset=asset_obj,
            max_records=100,
        )
        db.commit()
        assessment_id = assessment.id

    rem_res = client.post(
        "/api/v1/remediations",
        headers=API_HEADERS,
        json={
            "assessment_id": assessment_id,
            "finding_code": "COOKIE_MISSING_SECURE_FLAG",
            "assignee": "AppSec",
        },
    )
    assert rem_res.status_code == 201
    task_id = rem_res.json()["id"]

    # 2. Markdown & JSON executive report exports.
    md_res = client.get(f"/api/v1/assessments/{assessment_id}/report.md", headers=API_HEADERS)
    assert md_res.status_code == 200
    assert md_res.headers["content-type"].startswith("text/markdown")
    assert md_res.headers["cache-control"] == "no-store"
    assert md_res.headers["x-content-type-options"] == "nosniff"
    assert "ops.example.com" in md_res.text
    assert "COOKIE_MISSING_SECURE_FLAG" in md_res.text

    json_res = client.get(f"/api/v1/assessments/{assessment_id}/report.json", headers=API_HEADERS)
    assert json_res.status_code == 200
    assert json_res.headers["content-type"].startswith("application/json")
    assert json_res.headers["cache-control"] == "no-store"
    report_doc = json_res.json()
    assert report_doc["assessment"]["id"] == assessment_id
    assert len(report_doc["remediations"]) == 1

    assert (
        client.get("/api/v1/assessments/does-not-exist/report.md", headers=API_HEADERS).status_code
        == 404
    )

    # 3. System diagnostics endpoint.
    diag = client.get("/api/v1/system/diagnostics", headers=API_HEADERS)
    assert diag.status_code == 200
    diag_data = diag.json()
    assert diag_data["database"]["status"] == "ok"
    assert diag_data["database"]["latency_ms"] >= 0
    assert diag_data["webhook"]["dns_pinned"] is True
    assert diag_data["webhook"]["tls_minimum"] == "TLSv1.2"
    assert diag_data["audit_chain"]["integrity_valid"] is True

    # 4. Security summary endpoint + webhook test endpoint (unconfigured -> 400, mocked -> 200).
    sec_sum = client.get("/api/v1/security/summary", headers=API_HEADERS)
    assert sec_sum.status_code == 200
    sum_data = sec_sum.json()
    assert set(sum_data["by_severity"].keys()) == {"critical", "high", "medium", "low"}
    assert isinstance(sum_data["by_rule"], list)
    assert isinstance(sum_data["top_sources"], list)

    import app.main as main_module

    unconf = client.post("/api/v1/security/webhook/test", headers=API_HEADERS)
    assert unconf.status_code == 400

    called_with = []

    async def _fake_webhook(url, secret, payload):
        called_with.append((url, secret, payload))

    monkeypatch.setattr(
        main_module.settings, "security_alert_webhook_url", "https://hooks.example.com/alert"
    )
    monkeypatch.setattr(main_module.settings, "security_alert_webhook_secret", "S" * 32)
    monkeypatch.setattr(main_module, "deliver_security_webhook", _fake_webhook)
    wh_ok = client.post("/api/v1/security/webhook/test", headers=API_HEADERS)
    assert wh_ok.status_code == 200
    assert wh_ok.json()["delivered"] is True
    assert len(called_with) == 1

    # Webhook test must log to audit (webhook.tested) without polluting intrusion signals.
    wh_audit = client.get("/api/v1/audit?event_type=webhook.", headers=API_HEADERS)
    assert wh_audit.status_code == 200
    assert any(ev["event_type"] == "webhook.tested" for ev in wh_audit.json())
    sec_events = client.get("/api/v1/security/events?limit=50", headers=API_HEADERS).json()
    assert all(ev["event_type"] != "webhook.tested" for ev in sec_events)

    # 5. Audit filtering with wildcard escaping.
    filtered = client.get(
        "/api/v1/audit?event_type=asset.&subject=ops.example.com", headers=API_HEADERS
    )
    assert filtered.status_code == 200
    assert len(filtered.json()) >= 1
    assert all(ev["event_type"].startswith("asset.") for ev in filtered.json())
    escaped = client.get("/api/v1/audit?event_type=%25", headers=API_HEADERS)
    assert escaped.status_code == 200
    assert escaped.json() == []

    # 6. Manual queue tick when empty vs with a queued job.
    with SessionLocal() as db:
        for job in db.query(AssessmentJob).filter(AssessmentJob.status == "queued").all():
            job.status = "cancelled"
        db.commit()

    idle_tick = client.post("/api/v1/assessment-jobs/run-next", headers=API_HEADERS)
    assert idle_tick.status_code == 200
    assert idle_tick.json() == {"processed": False, "job": None}

    queued = client.post(
        "/api/v1/assessment-jobs",
        headers={**API_HEADERS, "Idempotency-Key": "ops-run-next-key-001"},
        json={"asset_id": asset_id},
    )
    assert queued.status_code in (200, 201, 202)
    queued_id = queued.json()["id"]

    async def _fake_assess(*args, **kwargs):
        return {
            "target": "ops.example.com",
            "status": "completed",
            "score": 10,
            "risk_level": "low",
            "findings": [],
            "evidence": {"tls": {"protocol": "TLSv1.3"}, "web": {"status_code": 200}, "dns": {}},
            "risk_explanation": {},
        }

    import app.worker as worker_module

    monkeypatch.setattr(worker_module, "assess_domain", _fake_assess)
    ran = client.post("/api/v1/assessment-jobs/run-next", headers=API_HEADERS)
    assert ran.status_code == 200
    ran_body = ran.json()
    assert ran_body["processed"] is True
    assert ran_body["job"]["id"] == queued_id
    assert ran_body["job"]["status"] == "succeeded"
    assert ran_body["job"]["assessment_id"] is not None

    # 7. RBAC enforcement for read_only key on new mutating endpoints.
    ro_key = client.post(
        "/api/v1/credentials",
        headers=API_HEADERS,
        json={"label": "RO checker", "role": "read_only"},
    ).json()["secret"]
    ro_headers = {"X-API-Key": ro_key}
    assert client.delete(f"/api/v1/assets/{asset_id}", headers=ro_headers).status_code == 403
    assert client.delete(f"/api/v1/remediations/{task_id}", headers=ro_headers).status_code == 403
    assert client.post("/api/v1/assessment-jobs/run-next", headers=ro_headers).status_code == 403
    assert client.post("/api/v1/security/webhook/test", headers=ro_headers).status_code == 403
    assert client.get("/api/v1/system/diagnostics", headers=ro_headers).status_code == 403

    auditor_key = client.post(
        "/api/v1/credentials",
        headers=API_HEADERS,
        json={"label": "Auditor checker", "role": "auditor"},
    ).json()["secret"]
    assert (
        client.get("/api/v1/system/diagnostics", headers={"X-API-Key": auditor_key}).status_code
        == 200
    )

    # 8. Delete asset: blocked with 409 while running, succeeds & preserves history otherwise.
    queued2 = client.post(
        "/api/v1/assessment-jobs",
        headers={**API_HEADERS, "Idempotency-Key": "ops-cancel-on-delete-002"},
        json={"asset_id": asset_id},
    )
    queued2_id = queued2.json()["id"]

    with SessionLocal() as db:
        j = db.get(AssessmentJob, queued2_id)
        j.status = "running"
        db.commit()
    assert client.delete(f"/api/v1/assets/{asset_id}", headers=API_HEADERS).status_code == 409

    with SessionLocal() as db:
        j = db.get(AssessmentJob, queued2_id)
        j.status = "queued"
        db.commit()

    del_asset = client.delete(f"/api/v1/assets/{asset_id}", headers=API_HEADERS)
    assert del_asset.status_code == 200
    assert del_asset.json()["status"] == "deleted"

    with SessionLocal() as db:
        j = db.get(AssessmentJob, queued2_id)
        assert j.status == "cancelled"
        assert j.asset_id is None
    # Historical assessment remains accessible.
    preserved = client.get(f"/api/v1/assessments/{assessment_id}/report.json", headers=API_HEADERS)
    assert preserved.status_code == 200

    # 9. Delete remediation task & verify 404 on repeat.
    del_rem = client.delete(f"/api/v1/remediations/{task_id}", headers=API_HEADERS)
    assert del_rem.status_code == 200
    assert del_rem.json()["status"] == "deleted"
    assert client.delete(f"/api/v1/remediations/{task_id}", headers=API_HEADERS).status_code == 404

    # 10. Audit hash-chain remains completely valid after all operations.
    integrity = client.get("/api/v1/audit/integrity", headers=API_HEADERS)
    assert integrity.status_code == 200
    assert integrity.json()["integrity_valid"] is True


def test_enterprise_bulk_operations_credential_rotation_portfolio_and_metrics(client):
    from app.models import AssessmentJob, Asset
    from app.services.assessment_store import add_assessment_result

    future = (datetime.now(UTC) + timedelta(days=60)).isoformat()

    # 1. Bulk import assets: 2 valid, 1 duplicate in batch, 1 out-of-scope rejected.
    imp = client.post(
        "/api/v1/assets/bulk-import",
        headers=API_HEADERS,
        json={
            "assets": [
                {
                    "hostname": "fleet-a.example.com",
                    "name": "Fleet A",
                    "owner": "SecOps",
                    "environment": "production",
                    "criticality": 1.5,
                    "authorization_expires_at": future,
                    "authorization_reference": "CHG-BULK-1",
                    "tags": ["tier-1"],
                },
                {
                    "hostname": "fleet-b.example.com",
                    "name": "Fleet B",
                    "owner": "SRE",
                    "environment": "staging",
                    "criticality": 1.0,
                    "authorization_expires_at": future,
                    "authorization_reference": "CHG-BULK-2",
                },
                {
                    "hostname": "fleet-a.example.com",
                    "name": "Duplicate A",
                    "owner": "SecOps",
                    "environment": "production",
                    "criticality": 1.0,
                    "authorization_expires_at": future,
                    "authorization_reference": "CHG-BULK-DUP",
                },
                {
                    "hostname": "evil.unauthorized.invalid",
                    "name": "Blocked",
                    "owner": "Unknown",
                    "environment": "production",
                    "criticality": 1.0,
                    "authorization_expires_at": future,
                    "authorization_reference": "CHG-BULK-BAD",
                },
            ]
        },
    )
    assert imp.status_code == 201
    imp_body = imp.json()
    assert imp_body["created_count"] == 2
    assert imp_body["skipped_count"] == 1
    assert imp_body["rejected_count"] == 1
    fleet_a_id = imp_body["created"][0]["id"]

    # 2. Fleet enqueue-all filtered by environment + deduplication on immediate repeat.
    with SessionLocal() as db:
        for job in (
            db.query(AssessmentJob)
            .filter(AssessmentJob.status.in_(("queued", "running", "cancel_requested")))
            .all()
        ):
            job.status = "cancelled"
        db.commit()

    enq_prod = client.post(
        "/api/v1/assessment-jobs/enqueue-all",
        headers=API_HEADERS,
        json={"environment": "production"},
    )
    assert enq_prod.status_code == 202
    assert enq_prod.json()["queued_count"] >= 1
    enq_repeat = client.post(
        "/api/v1/assessment-jobs/enqueue-all",
        headers=API_HEADERS,
        json={"environment": "production"},
    )
    assert enq_repeat.status_code == 202
    assert enq_repeat.json()["queued_count"] == 0
    assert enq_repeat.json()["skipped_in_flight_count"] >= 1

    # 3. Bulk create & bulk update remediation tasks.
    with SessionLocal() as db:
        asset_obj = db.get(Asset, fleet_a_id)
        assessment = add_assessment_result(
            db,
            {
                "target": "fleet-a.example.com",
                "status": "completed",
                "score": 78,
                "risk_level": "high",
                "findings": [
                    {
                        "code": "CORS_WILDCARD_WITH_CREDENTIALS",
                        "title": "CORS wildcard with credentials",
                        "severity": "high",
                        "category": "web-security",
                    },
                    {
                        "code": "MISSING_CSP",
                        "title": "Missing CSP",
                        "severity": "medium",
                        "category": "web-security",
                    },
                    {
                        "code": "COOKIE_MISSING_SAMESITE",
                        "title": "Missing SameSite",
                        "severity": "low",
                        "category": "web-security",
                    },
                ],
                "evidence": {},
                "risk_explanation": {"model": "sentinel-exponential-v2", "drivers": []},
            },
            asset=asset_obj,
            max_records=100,
        )
        db.commit()
        assessment_id = assessment.id

    bulk_rem = client.post(
        "/api/v1/remediations/bulk",
        headers=API_HEADERS,
        json={"assessment_id": assessment_id, "min_severity": "medium", "assignee": "AppSec"},
    )
    assert bulk_rem.status_code == 201
    assert bulk_rem.json()["created_count"] == 2
    task_ids = [t["id"] for t in bulk_rem.json()["tasks"]]

    # Repeat skips already-existing tasks.
    bulk_rem_dup = client.post(
        "/api/v1/remediations/bulk",
        headers=API_HEADERS,
        json={"assessment_id": assessment_id, "min_severity": "medium"},
    )
    assert bulk_rem_dup.status_code == 201
    assert bulk_rem_dup.json()["created_count"] == 0
    assert bulk_rem_dup.json()["skipped_existing_count"] == 2

    bulk_patch = client.patch(
        "/api/v1/remediations/bulk",
        headers=API_HEADERS,
        json={"task_ids": task_ids, "status": "resolved"},
    )
    assert bulk_patch.status_code == 200
    assert bulk_patch.json()["updated_count"] == 2

    # 4. Managed API credential rotation (immediate + overlapping self-rotation guard).
    svc = client.post(
        "/api/v1/credentials",
        headers=API_HEADERS,
        json={"label": "CI Runner", "role": "analyst"},
    ).json()
    old_secret = svc["secret"]
    old_id = svc["credential"]["id"]

    rotated = client.post(
        f"/api/v1/credentials/{old_id}/rotate",
        headers=API_HEADERS,
        json={"revoke_previous": True},
    )
    assert rotated.status_code == 201
    assert rotated.headers["cache-control"] == "no-store"
    rot_body = rotated.json()
    assert rot_body["previous_revoked"] is True
    assert client.get("/api/v1/me", headers={"X-API-Key": old_secret}).status_code == 401
    assert client.get("/api/v1/me", headers={"X-API-Key": rot_body["secret"]}).status_code == 200

    # Rotating an already-revoked credential fails with 409.
    assert (
        client.post(f"/api/v1/credentials/{old_id}/rotate", headers=API_HEADERS).status_code == 409
    )

    # Self-rotation with revoke_previous=True is blocked (409); overlap mode succeeds (201).
    admin_svc = client.post(
        "/api/v1/credentials",
        headers=API_HEADERS,
        json={"label": "Managed Admin", "role": "admin"},
    ).json()
    admin_headers = {"X-API-Key": admin_svc["secret"]}
    admin_id = admin_svc["credential"]["id"]
    assert (
        client.post(
            f"/api/v1/credentials/{admin_id}/rotate",
            headers=admin_headers,
            json={"revoke_previous": True},
        ).status_code
        == 409
    )
    overlap = client.post(
        f"/api/v1/credentials/{admin_id}/rotate",
        headers=admin_headers,
        json={"revoke_previous": False},
    )
    assert overlap.status_code == 201
    assert overlap.json()["previous_revoked"] is False
    # Both old and new secrets work during overlap window.
    assert client.get("/api/v1/me", headers=admin_headers).status_code == 200
    assert (
        client.get("/api/v1/me", headers={"X-API-Key": overlap.json()["secret"]}).status_code == 200
    )

    # 5. Executive portfolio Markdown export & Prometheus / OpenMetrics endpoint.
    portfolio = client.get("/api/v1/exports/portfolio.md", headers=API_HEADERS)
    assert portfolio.status_code == 200
    assert portfolio.headers["content-type"].startswith("text/markdown")
    assert portfolio.headers["cache-control"] == "no-store"
    assert "SENTINEL Executive Portfolio Security Briefing" in portfolio.text
    assert "fleet-a.example.com" in portfolio.text

    metrics = client.get("/api/v1/metrics", headers=API_HEADERS)
    assert metrics.status_code == 200
    assert metrics.headers["content-type"].startswith("text/plain")
    assert "sentinel_database_up 1" in metrics.text
    assert 'sentinel_assets_total{status="active"}' in metrics.text
    assert "sentinel_audit_chain_valid 1" in metrics.text

    # 6. RBAC: read_only blocked from all new mutating/system endpoints.
    ro_secret = client.post(
        "/api/v1/credentials",
        headers=API_HEADERS,
        json={"label": "Phase4 RO", "role": "read_only"},
    ).json()["secret"]
    ro_h = {"X-API-Key": ro_secret}
    assert client.get("/api/v1/metrics", headers=ro_h).status_code == 403
    assert client.get("/api/v1/exports/portfolio.md", headers=ro_h).status_code == 403
    assert (
        client.post("/api/v1/assets/bulk-import", headers=ro_h, json={"assets": [{}]}).status_code
        == 403
    )
    assert client.post("/api/v1/assessment-jobs/enqueue-all", headers=ro_h).status_code == 403
    assert (
        client.post(
            "/api/v1/remediations/bulk", headers=ro_h, json={"assessment_id": assessment_id}
        ).status_code
        == 403
    )
    assert (
        client.patch(
            "/api/v1/remediations/bulk",
            headers=ro_h,
            json={"task_ids": task_ids, "status": "open"},
        ).status_code
        == 403
    )
    assert client.post(f"/api/v1/credentials/{admin_id}/rotate", headers=ro_h).status_code == 403

    # 7. Audit hash chain stays completely valid.
    assert (
        client.get("/api/v1/audit/integrity", headers=API_HEADERS).json()["integrity_valid"] is True
    )
