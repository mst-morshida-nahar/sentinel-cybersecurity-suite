import hashlib
import json
import logging
import secrets
import time
from collections import Counter
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal
from uuid import uuid4

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from redis.asyncio import Redis
from sqlalchemy import desc, func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.background import BackgroundTasks

from app.auth import ROLE_PERMISSIONS, ApiPrincipal, require_api_key
from app.config import get_settings
from app.database import Base, SessionLocal, engine, get_db
from app.models import (
    LEGACY_TENANT_ID,
    ApiCredential,
    Assessment,
    AssessmentJob,
    Asset,
    AuditEvent,
    RemediationTask,
    Tenant,
)
from app.plans import get_public_plan_catalog
from app.routes.jobs import router as assessment_jobs_router
from app.schemas import (
    AssessmentRequest,
    AssessmentResponse,
    AssetBulkImportRequest,
    AssetCreate,
    AssetDriftResponse,
    AssetResponse,
    AssetUpdate,
    BulkRemediationCreateRequest,
    BulkRemediationUpdateRequest,
    CredentialCreate,
    CredentialCreatedResponse,
    CredentialResponse,
    CredentialRevokeResponse,
    CredentialRotatedResponse,
    CredentialRotateRequest,
    DriftFindingItem,
    OverviewResponse,
    RemediationCreate,
    RemediationResponse,
    RemediationUpdate,
    SecretScanRequest,
)
from app.services.assessment_store import add_assessment_result
from app.services.audit import record_audit_event, verify_audit_chain
from app.services.controls import CONTROL_CATALOG, controls_for_findings
from app.services.posture import assess_domain
from app.services.rate_limit import RateLimiterUnavailable, RedisSlidingWindowLimiter
from app.services.request_limits import RequestBodySizeLimitMiddleware
from app.services.scope import ScopeViolation, authorize_domain
from app.services.secrets import scan_text
from app.services.security_monitor import (
    classify_honeypot_path,
    classify_security_response,
    persist_security_evidence,
    resolve_client_ip,
)
from app.services.webhook import deliver_security_webhook

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(application: FastAPI):
    # Development/test bootstrap only. Production containers run Alembic before
    # Uvicorn; schema changes must never be hidden behind create_all.
    if settings.environment != "production":
        Base.metadata.create_all(bind=engine)
        with SessionLocal() as db:
            if db.get(Tenant, LEGACY_TENANT_ID) is None:
                db.add(
                    Tenant(
                        id=LEGACY_TENANT_ID,
                        slug="legacy-installation",
                        name="Legacy Installation",
                        workspace_type="legacy",
                        status="active",
                    )
                )
                try:
                    db.commit()
                except IntegrityError:
                    db.rollback()

    redis_client: Redis | None = None
    application.state.redis = None
    application.state.rate_limiter = None
    if settings.redis_url:
        redis_client = Redis.from_url(
            settings.redis_url,
            decode_responses=False,
            socket_connect_timeout=1.5,
            socket_timeout=1.5,
            health_check_interval=30,
            max_connections=64,
        )
        try:
            await redis_client.ping()
        except Exception as exc:
            await redis_client.aclose()
            raise RuntimeError(
                "Shared Redis protection is unavailable; API startup refused."
            ) from exc
        application.state.redis = redis_client
        application.state.rate_limiter = RedisSlidingWindowLimiter(redis_client)

    try:
        yield
    finally:
        if redis_client is not None:
            await redis_client.aclose()


settings = get_settings()
is_production = settings.environment == "production"
app = FastAPI(
    title="SENTINEL Defensive Security Platform",
    version="0.7.0-pre",
    description="Authorized asset governance, posture assessment, remediation and tamper-evident audit.",
    docs_url=None if is_production else "/docs",
    redoc_url=None if is_production else "/redoc",
    openapi_url=None if is_production else "/openapi.json",
    lifespan=lifespan,
)
app.add_middleware(
    RequestBodySizeLimitMiddleware,
    max_bytes=settings.max_request_body_bytes,
)


async def _send_security_webhook(url: str, secret: str, payload: dict) -> None:
    try:
        await deliver_security_webhook(url, secret, payload)
    except (httpx.HTTPError, ValueError):
        # Do not log the URL, secret, body or any attacker-supplied values.
        logger.warning("Security webhook delivery failed.")


@app.middleware("http")
async def security_response_headers(request, call_next):
    request_id = uuid4().hex
    request.state.request_id = request_id
    response = None
    source_ip = resolve_client_ip(
        peer_ip=request.client.host if request.client else None,
        x_real_ip=request.headers.get("X-Real-IP"),
        trusted_proxy_cidrs=settings.trusted_proxy_cidr_list,
        cf_connecting_ip=request.headers.get("CF-Connecting-IP"),
        trust_cf_connecting_ip=getattr(settings, "trust_cloudflare_ip_header", False),
    )

    is_api_request = request.url.path.startswith("/api/v1/") and request.method.upper() != "OPTIONS"
    is_worker_tick_request = (
        request.url.path == "/internal/worker/tick" and request.method.upper() != "OPTIONS"
    )
    honeypot_rule = classify_honeypot_path(request.url.path)
    if is_api_request or is_worker_tick_request or honeypot_rule:
        limiter = getattr(request.app.state, "rate_limiter", None)
        if limiter is None and settings.environment == "production":
            response = JSONResponse(
                status_code=503,
                content={"detail": "Request protection is temporarily unavailable."},
            )
        elif limiter is not None:
            ip_identity = hashlib.sha256(source_ip.encode("utf-8")).hexdigest()
            policies = []
            if is_api_request:
                supplied_key = request.headers.get("X-API-Key", "")
                key_identity = hashlib.sha256(
                    (supplied_key if supplied_key else "anonymous:" + source_ip).encode("utf-8")
                ).hexdigest()
                policies.extend(
                    [
                        ("ip", ip_identity, settings.ip_rate_limit_per_minute),
                        ("key", key_identity, settings.api_rate_limit_per_minute),
                    ]
                )
                if request.method.upper() == "POST" and request.url.path.endswith("/assessments"):
                    policies.append(
                        ("assessment", key_identity, settings.assessment_rate_limit_per_minute)
                    )
                if (
                    request.method.upper() == "POST"
                    and request.url.path == "/api/v1/assessment-jobs"
                ):
                    policies.append(
                        (
                            "assessment-job",
                            key_identity,
                            settings.assessment_job_rate_limit_per_minute,
                        )
                    )
                if request.method.upper() == "POST" and request.url.path.endswith("/secrets/scan"):
                    policies.append(
                        ("secret-scan", key_identity, settings.secret_scan_rate_limit_per_minute)
                    )
            elif is_worker_tick_request:
                supplied_secret = request.headers.get("X-Sentinel-Worker-Secret", "")
                secret_identity = hashlib.sha256(
                    (supplied_secret if supplied_secret else "anonymous:" + source_ip).encode(
                        "utf-8"
                    )
                ).hexdigest()
                policies.extend(
                    [
                        ("worker-tick-ip", ip_identity, settings.ip_rate_limit_per_minute),
                        (
                            "worker-tick",
                            secret_identity,
                            settings.worker_tick_rate_limit_per_minute,
                        ),
                    ]
                )
            else:
                # Decoy paths bypass the /api prefix; cap evidence and alert
                # volume separately so scanners cannot fill the audit journal.
                policies.append(("honeypot", ip_identity, settings.honeypot_event_limit_per_minute))
            try:
                for bucket, identity, limit in policies:
                    decision = await limiter.check(
                        f"sentinel:rate:{bucket}:{identity}",
                        limit,
                        settings.rate_limit_window_seconds,
                    )
                    if not decision.allowed:
                        response = JSONResponse(
                            status_code=429,
                            content={"detail": "Request rate limit exceeded. Retry later."},
                            headers={"Retry-After": str(decision.retry_after_seconds)},
                        )
                        break
            except RateLimiterUnavailable:
                response = JSONResponse(
                    status_code=503,
                    content={"detail": "Request protection is temporarily unavailable."},
                )

    if response is None:
        response = await call_next(request)

    response.headers.setdefault("X-Request-ID", request_id)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")

    signal = classify_security_response(request.url.path, response.status_code)
    limiter = getattr(request.app.state, "rate_limiter", None)
    if signal and settings.environment == "production" and limiter is None:
        # Do not write unbounded honeypot/auth telemetry when the shared
        # protection store is absent; production API protection fails closed.
        signal = None
    if signal and limiter is not None:
        try:
            event_identity = hashlib.sha256(source_ip.encode("utf-8")).hexdigest()
            event_budget = await limiter.check(
                f"sentinel:rate:security-event-audit:{event_identity}",
                settings.security_event_audit_limit_per_minute,
                settings.rate_limit_window_seconds,
            )
            if not event_budget.allowed:
                signal = None
        except RateLimiterUnavailable:
            # If the shared limiter is unavailable, do not amplify a possible
            # flood by persisting additional signal events.
            signal = None
    if signal:
        try:
            with SessionLocal() as db:
                alerts = persist_security_evidence(
                    db,
                    signal=signal,
                    source_ip=source_ip,
                    path=request.url.path,
                    method=request.method,
                    user_agent=request.headers.get("User-Agent", ""),
                    request_id=request_id,
                    auth_failure_threshold=settings.auth_failure_threshold,
                    auth_failure_window_seconds=settings.auth_failure_window_seconds,
                )
                db.commit()
            if (
                alerts
                and settings.security_alert_webhook_url
                and settings.security_alert_webhook_secret
            ):
                tasks = BackgroundTasks()
                existing_background = response.background
                if isinstance(existing_background, BackgroundTasks):
                    tasks.tasks.extend(existing_background.tasks)
                elif existing_background is not None:
                    tasks.tasks.append(existing_background)
                for alert in alerts:
                    tasks.add_task(
                        _send_security_webhook,
                        settings.security_alert_webhook_url,
                        settings.security_alert_webhook_secret,
                        alert,
                    )
                response.background = tasks
        except Exception:
            # Evidence persistence must not turn an otherwise handled request
            # into an application error; the server log carries only the class.
            logger.exception("Unable to persist SENTINEL security evidence.")

    return response


# Registered last so CORSMiddleware is outermost and attaches CORS headers even
# to early 413/429/503 responses emitted by inner protection middlewares.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "X-API-Key", "Idempotency-Key"],
    expose_headers=["Retry-After", "X-Request-ID"],
)


@app.post("/internal/worker/tick", include_in_schema=False)
async def internal_worker_tick(
    x_sentinel_worker_secret: str | None = Header(
        default=None,
        alias="X-Sentinel-Worker-Secret",
    ),
):
    """Process one queued assessment from a trusted cloud scheduler."""
    if (
        not settings.worker_tick_enabled
        or not settings.worker_tick_secret
        or not x_sentinel_worker_secret
        or not secrets.compare_digest(x_sentinel_worker_secret, settings.worker_tick_secret)
    ):
        raise HTTPException(status_code=404, detail="Not found.")

    from app.worker import process_one_job

    job_id = await process_one_job()
    return {"processed": job_id is not None}


app.include_router(assessment_jobs_router)


@app.get("/api/v1/me", dependencies=[Depends(require_api_key)])
def read_api_identity(principal: ApiPrincipal = Depends(require_api_key)):
    permissions = ROLE_PERMISSIONS.get(principal.role, frozenset())
    return {
        "credential_id": principal.credential_id,
        "role": principal.role,
        "credential_source": principal.credential_source,
        "permissions": sorted(permissions),
    }


@app.get(
    "/api/v1/credentials",
    response_model=list[CredentialResponse],
    dependencies=[Depends(require_api_key)],
)
def list_api_credentials(db: Session = Depends(get_db)):
    return db.scalars(select(ApiCredential).order_by(desc(ApiCredential.created_at))).all()


@app.post(
    "/api/v1/credentials",
    response_model=CredentialCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_api_key)],
)
def create_api_credential(
    payload: CredentialCreate,
    response: Response,
    principal: ApiPrincipal = Depends(require_api_key),
    db: Session = Depends(get_db),
):
    now = datetime.now(UTC)
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT pg_advisory_xact_lock(:lock_key)"),
            {"lock_key": 7812340912346},
        )
    active_count = (
        db.scalar(
            select(func.count())
            .select_from(ApiCredential)
            .where(
                ApiCredential.revoked_at.is_(None),
                (ApiCredential.expires_at.is_(None)) | (ApiCredential.expires_at > now),
            )
        )
        or 0
    )
    if active_count >= 250:
        raise HTTPException(
            status_code=409, detail="The active API credential limit has been reached."
        )

    secret = secrets.token_urlsafe(48)
    item = ApiCredential(
        label=payload.label,
        role=payload.role,
        key_hash=hashlib.sha256(secret.encode("utf-8")).hexdigest(),
        key_prefix=secret[:12],
        expires_at=payload.expires_at or (now + timedelta(days=90)),
        created_by=principal.credential_id,
        created_at=now,
    )
    db.add(item)
    db.flush()
    db.add(
        record_audit_event(
            db,
            event_type="api_credential.created",
            subject=item.label,
            details=f"credential_id={item.id}; role={item.role}; key_prefix={item.key_prefix}; actor={principal.credential_id}",
        )
    )
    db.commit()
    db.refresh(item)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return {"credential": item, "secret": secret}


@app.post(
    "/api/v1/credentials/{credential_id}/rotate",
    response_model=CredentialRotatedResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_api_key)],
)
def rotate_api_credential(
    credential_id: str,
    response: Response,
    payload: CredentialRotateRequest | None = None,
    principal: ApiPrincipal = Depends(require_api_key),
    db: Session = Depends(get_db),
):
    """Issue a replacement credential with the same label/role and optionally revoke the prior one."""
    req = payload or CredentialRotateRequest()
    now = datetime.now(UTC)
    if db.get_bind().dialect.name == "postgresql":
        db.execute(
            text("SELECT pg_advisory_xact_lock(:lock_key)"),
            {"lock_key": 7812340912346},
        )
    previous = db.scalar(
        select(ApiCredential).where(ApiCredential.id == credential_id).with_for_update()
    )
    if previous is None:
        raise HTTPException(status_code=404, detail="API credential not found.")
    if previous.revoked_at is not None:
        raise HTTPException(status_code=409, detail="Cannot rotate a revoked API credential.")
    if (
        req.revoke_previous
        and principal.credential_source == "database"
        and principal.credential_id == previous.id
    ):
        raise HTTPException(
            status_code=409,
            detail="Set revoke_previous=false to perform overlapping self-rotation, or rotate using another admin key.",
        )

    active_count = (
        db.scalar(
            select(func.count())
            .select_from(ApiCredential)
            .where(
                ApiCredential.revoked_at.is_(None),
                (ApiCredential.expires_at.is_(None)) | (ApiCredential.expires_at > now),
            )
        )
        or 0
    )
    previous_is_active = previous.expires_at is None or _aware_utc(previous.expires_at) > now
    effective_after = (
        active_count if (req.revoke_previous and previous_is_active) else active_count + 1
    )
    if effective_after > 250:
        raise HTTPException(
            status_code=409, detail="The active API credential limit has been reached."
        )

    secret = secrets.token_urlsafe(48)
    replacement = ApiCredential(
        label=previous.label,
        role=previous.role,
        key_hash=hashlib.sha256(secret.encode("utf-8")).hexdigest(),
        key_prefix=secret[:12],
        expires_at=req.expires_at or (now + timedelta(days=90)),
        created_by=principal.credential_id,
        created_at=now,
    )
    db.add(replacement)
    previous_revoked = False
    if req.revoke_previous:
        previous.revoked_at = now
        previous_revoked = True
    db.flush()
    db.add(
        record_audit_event(
            db,
            event_type="api_credential.rotated",
            subject=replacement.label,
            details=(
                f"new_credential_id={replacement.id}; previous_credential_id={previous.id}; "
                f"role={replacement.role}; previous_revoked={str(previous_revoked).lower()}; "
                f"actor={principal.credential_id}"
            ),
        )
    )
    db.commit()
    db.refresh(replacement)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return {
        "credential": replacement,
        "secret": secret,
        "previous_credential_id": previous.id,
        "previous_revoked": previous_revoked,
    }


@app.post(
    "/api/v1/credentials/{credential_id}/revoke",
    response_model=CredentialRevokeResponse,
    dependencies=[Depends(require_api_key)],
)
def revoke_api_credential(
    credential_id: str,
    principal: ApiPrincipal = Depends(require_api_key),
    db: Session = Depends(get_db),
):
    item = db.scalar(
        select(ApiCredential).where(ApiCredential.id == credential_id).with_for_update()
    )
    if item is None:
        raise HTTPException(status_code=404, detail="API credential not found.")
    if principal.credential_source == "database" and principal.credential_id == item.id:
        raise HTTPException(
            status_code=409,
            detail="A managed credential cannot revoke itself; use a different admin credential.",
        )
    if item.revoked_at is None:
        item.revoked_at = datetime.now(UTC)
        db.add(
            record_audit_event(
                db,
                event_type="api_credential.revoked",
                subject=item.label,
                details=f"credential_id={item.id}; role={item.role}; actor={principal.credential_id}",
            )
        )
        db.commit()
        db.refresh(item)
    return {"id": item.id, "status": "revoked", "revoked_at": item.revoked_at}


def _aware_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _ensure_asset_authorization(asset: Asset) -> None:
    expires = _aware_utc(asset.authorization_expires_at)
    if asset.status != "active":
        raise HTTPException(status_code=409, detail="Asset is not active.")
    if expires <= datetime.now(UTC):
        raise HTTPException(
            status_code=403,
            detail="Asset authorization has expired. Renew its authorization record before assessment.",
        )


def _persist_assessment(
    db: Session,
    result: dict,
    asset: Asset | None = None,
) -> Assessment:
    item = add_assessment_result(
        db,
        result,
        asset,
        max_records=settings.max_assessment_records,
    )
    db.commit()
    db.refresh(item)
    return item


@app.get("/healthz")
def healthz():
    return {
        "status": "ok",
        "service": "sentinel-api",
        "version": "0.7.0-pre",
        "timestamp": datetime.now(UTC).isoformat(),
    }


@app.get("/readyz")
def readyz(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        if settings.environment == "production":
            from alembic.config import Config
            from alembic.runtime.migration import MigrationContext
            from alembic.script import ScriptDirectory

            migration_config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
            expected_revision = ScriptDirectory.from_config(migration_config).get_current_head()
            migration_context = MigrationContext.configure(db.connection())
            current_revision = migration_context.get_current_revision()
            if current_revision != expected_revision:
                raise HTTPException(
                    status_code=503,
                    detail="Database migrations are not at the current application revision.",
                )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Database readiness check failed.") from exc
    return {"status": "ready", "database": "reachable"}


@app.get("/api/v1/plans")
def read_public_plan_catalog(
    workspace_type: Literal["personal", "company"] | None = Query(default=None),
):
    """Return public Free Early Access and future plan previews without authentication."""
    return get_public_plan_catalog(workspace_type)


@app.get("/api/v1/config", dependencies=[Depends(require_api_key)])
def read_config():
    return {
        "version": "0.7.0-pre",
        "authorized_domains": settings.allowed_domain_list,
        "features": [
            "dns-pinned-https-headers",
            "tls-certificate",
            "dns-email-posture",
            "explainable-risk-v2",
            "asset-inventory",
            "time-bounded-authorization",
            "remediation-workflow",
            "tamper-evident-audit",
            "control-catalog",
            "alembic-migrations",
            "overlapping-api-key-rotation",
            "audited-csv-exports",
            "extended-dns-posture",
            "security-header-policy-analysis",
            "durable-assessment-jobs",
            "scheduled-assessment-jobs",
            "idempotent-job-requests",
            "postgresql-row-locked-worker-claims",
            "lease-based-worker-recovery",
            "bounded-job-retries-and-dead-letter",
            "cooperative-job-cancellation",
            "resource-bounded-assessment-worker-service",
            "route-level-rbac",
            "role-scoped-static-api-credentials",
            "database-managed-api-credentials",
            "credential-expiry-and-revocation",
        ],
        "network_policy": "HTTPS-only, validated public DNS answers, pinned IP connection, no redirects, headers-only response read",
    }


@app.get(
    "/api/v1/overview", response_model=OverviewResponse, dependencies=[Depends(require_api_key)]
)
def overview(db: Session = Depends(get_db)):
    assessment_count = db.scalar(select(func.count()).select_from(Assessment)) or 0
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    findings_count = 0
    for findings in db.scalars(select(Assessment.findings)).all():
        for finding in findings or []:
            findings_count += 1
            level = str(finding.get("severity", "info")).lower()
            severity_counts[level if level in severity_counts else "info"] += 1
    high_risk_count = (
        db.scalar(
            select(func.count())
            .select_from(Assessment)
            .where(Assessment.risk_level.in_(["high", "critical"]))
        )
        or 0
    )
    asset_count = db.scalar(select(func.count()).select_from(Asset)) or 0
    active_asset_count = (
        db.scalar(select(func.count()).select_from(Asset).where(Asset.status == "active")) or 0
    )
    open_remediation_count = (
        db.scalar(
            select(func.count())
            .select_from(RemediationTask)
            .where(RemediationTask.status.in_(["open", "in_progress"]))
        )
        or 0
    )
    pending_job_count = (
        db.scalar(
            select(func.count())
            .select_from(AssessmentJob)
            .where(AssessmentJob.status.in_(("queued", "running", "cancel_requested")))
        )
        or 0
    )
    dead_letter_job_count = (
        db.scalar(
            select(func.count())
            .select_from(AssessmentJob)
            .where(AssessmentJob.status == "dead_letter")
        )
        or 0
    )
    now = datetime.now(UTC)
    expiry_horizon = now + timedelta(days=14)
    expiring_authorization_count = (
        db.scalar(
            select(func.count())
            .select_from(Asset)
            .where(
                Asset.status == "active",
                Asset.authorization_expires_at > now,
                Asset.authorization_expires_at <= expiry_horizon,
            )
        )
        or 0
    )
    return OverviewResponse(
        assessment_count=assessment_count,
        findings_count=findings_count,
        high_risk_count=high_risk_count,
        authorized_domains=settings.allowed_domain_list,
        asset_count=asset_count,
        active_asset_count=active_asset_count,
        open_remediation_count=open_remediation_count,
        severity_counts=severity_counts,
        pending_job_count=pending_job_count,
        dead_letter_job_count=dead_letter_job_count,
        expiring_authorization_count=expiring_authorization_count,
    )


@app.get(
    "/api/v1/assets",
    response_model=list[AssetResponse],
    dependencies=[Depends(require_api_key)],
)
def list_assets(
    active_only: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    query = select(Asset).order_by(desc(Asset.updated_at)).limit(limit)
    if active_only:
        query = query.where(Asset.status == "active")
    return db.scalars(query).all()


@app.post(
    "/api/v1/assets",
    response_model=AssetResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_api_key)],
)
def create_asset(payload: AssetCreate, db: Session = Depends(get_db)):
    try:
        hostname = authorize_domain(payload.hostname, settings.allowed_domain_list)
    except ScopeViolation as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    item = Asset(
        hostname=hostname,
        name=payload.name.strip(),
        owner=payload.owner.strip(),
        environment=payload.environment,
        criticality=payload.criticality,
        authorization_expires_at=payload.authorization_expires_at,
        authorization_reference=payload.authorization_reference.strip(),
        tags=payload.tags,
        status="active",
    )
    existing = db.scalar(select(Asset.id).where(Asset.hostname == hostname))
    if existing:
        raise HTTPException(
            status_code=409, detail="An asset with this hostname is already registered."
        )

    db.add(item)
    try:
        db.flush()
        db.add(
            record_audit_event(
                db,
                event_type="asset.registered",
                subject=hostname,
                details=f"asset_id={item.id}; owner={item.owner}; authorization_ref={item.authorization_reference}",
            )
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409, detail="An asset with this hostname is already registered."
        ) from exc
    db.refresh(item)
    return item


@app.post(
    "/api/v1/assets/bulk-import",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_api_key)],
)
def bulk_import_assets(payload: AssetBulkImportRequest, db: Session = Depends(get_db)):
    """Validate and bulk-register up to 100 authorized assets, reporting per-row outcomes."""
    existing_hostnames = set(db.scalars(select(Asset.hostname)).all())
    seen_in_batch: set[str] = set()
    created: list[Asset] = []
    skipped: list[dict] = []
    rejected: list[dict] = []

    for index, raw_row in enumerate(payload.assets, start=1):
        raw_hostname = str(raw_row.get("hostname", "")).strip() if isinstance(raw_row, dict) else ""
        try:
            validated = AssetCreate.model_validate(raw_row)
        except ValidationError as exc:
            first_err = exc.errors()[0] if exc.errors() else {"msg": "Invalid asset payload."}
            field_path = ".".join(str(p) for p in first_err.get("loc", ()))
            reason = (
                f"{field_path}: {first_err.get('msg')}" if field_path else str(first_err.get("msg"))
            )
            rejected.append({"row": index, "hostname": raw_hostname, "reason": reason})
            continue

        try:
            hostname = authorize_domain(validated.hostname, settings.allowed_domain_list)
        except (ScopeViolation, ValueError) as exc:
            rejected.append({"row": index, "hostname": validated.hostname, "reason": str(exc)})
            continue

        if hostname in existing_hostnames or hostname in seen_in_batch:
            skipped.append(
                {"row": index, "hostname": hostname, "reason": "Hostname already registered."}
            )
            continue

        asset = Asset(
            hostname=hostname,
            name=validated.name.strip(),
            owner=validated.owner.strip(),
            environment=validated.environment,
            criticality=validated.criticality,
            authorization_expires_at=validated.authorization_expires_at,
            authorization_reference=validated.authorization_reference.strip(),
            tags=validated.tags,
            status="active",
        )
        db.add(asset)
        created.append(asset)
        seen_in_batch.add(hostname)

    if created:
        try:
            db.flush()
            db.add(
                record_audit_event(
                    db,
                    event_type="asset.bulk_imported",
                    subject=f"{len(created)}-assets",
                    details=(
                        f"created={len(created)}; skipped={len(skipped)}; rejected={len(rejected)}"
                    ),
                )
            )
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail="Bulk import conflicted with a concurrent asset registration. Retry the import.",
            ) from exc
        for item in created:
            db.refresh(item)

    return {
        "created_count": len(created),
        "skipped_count": len(skipped),
        "rejected_count": len(rejected),
        "created": [AssetResponse.model_validate(item).model_dump(mode="json") for item in created],
        "skipped": skipped,
        "rejected": rejected,
    }


@app.patch(
    "/api/v1/assets/{asset_id}",
    response_model=AssetResponse,
    dependencies=[Depends(require_api_key)],
)
def update_asset(asset_id: str, payload: AssetUpdate, db: Session = Depends(get_db)):
    item = db.get(Asset, asset_id)
    if not item:
        raise HTTPException(status_code=404, detail="Asset not found.")
    changes = payload.model_dump(exclude_unset=True)
    for key, value in changes.items():
        if key == "owner" and value is not None:
            value = value.strip()
        elif key == "name" and value is not None:
            value = value.strip()
        elif key == "authorization_reference" and value is not None:
            value = value.strip()
        setattr(item, key, value)
    item.updated_at = datetime.now(UTC)
    db.add(
        record_audit_event(
            db,
            event_type="asset.updated",
            subject=item.hostname,
            details=f"asset_id={item.id}; changed_fields={','.join(sorted(changes))}",
        )
    )
    db.commit()
    db.refresh(item)
    return item


@app.delete(
    "/api/v1/assets/{asset_id}",
    dependencies=[Depends(require_api_key)],
)
def delete_asset(asset_id: str, db: Session = Depends(get_db)):
    """Remove an asset while preserving historical assessments and audit evidence."""
    item = db.get(Asset, asset_id)
    if not item:
        raise HTTPException(status_code=404, detail="Asset not found.")

    active_jobs = (
        db.scalar(
            select(func.count())
            .select_from(AssessmentJob)
            .where(
                AssessmentJob.asset_id == item.id,
                AssessmentJob.status.in_(("running", "cancel_requested")),
            )
        )
        or 0
    )
    if active_jobs > 0:
        raise HTTPException(
            status_code=409,
            detail="Cannot delete an asset while an assessment job is actively running.",
        )

    now = datetime.now(UTC)
    hostname = item.hostname
    deleted_id = item.id
    db.execute(
        update(AssessmentJob)
        .where(AssessmentJob.asset_id == deleted_id, AssessmentJob.status == "queued")
        .values(
            status="cancelled",
            completed_at=now,
            updated_at=now,
            last_error="Cancelled because the registered asset was deleted.",
        )
    )
    db.execute(
        update(AssessmentJob).where(AssessmentJob.asset_id == deleted_id).values(asset_id=None)
    )
    db.execute(
        update(RemediationTask).where(RemediationTask.asset_id == deleted_id).values(asset_id=None)
    )
    db.execute(update(Assessment).where(Assessment.asset_id == deleted_id).values(asset_id=None))
    db.delete(item)
    db.flush()
    db.add(
        record_audit_event(
            db,
            event_type="asset.deleted",
            subject=hostname,
            details=f"asset_id={deleted_id}; preserved_history=true",
        )
    )
    db.commit()
    return {"id": deleted_id, "hostname": hostname, "status": "deleted"}


@app.post(
    "/api/v1/assets/{asset_id}/assessments",
    response_model=AssessmentResponse,
    dependencies=[Depends(require_api_key)],
)
async def assess_registered_asset(asset_id: str, db: Session = Depends(get_db)):
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found.")
    _ensure_asset_authorization(asset)
    try:
        result = await assess_domain(
            asset.hostname,
            settings.allowed_domain_list,
            timeout=settings.request_timeout_seconds,
            context={
                "asset_criticality": asset.criticality,
                "asset_id": asset.id,
                "asset_environment": asset.environment,
            },
        )
    except ScopeViolation as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _persist_assessment(db, result, asset=asset)


@app.get(
    "/api/v1/assessments",
    response_model=list[AssessmentResponse],
    dependencies=[Depends(require_api_key)],
)
def list_assessments(
    limit: int = Query(default=25, ge=1, le=100),
    asset_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    query = select(Assessment).order_by(desc(Assessment.created_at)).limit(limit)
    if asset_id:
        query = query.where(Assessment.asset_id == asset_id)
    return db.scalars(query).all()


@app.get(
    "/api/v1/assets/{asset_id}/drift",
    response_model=AssetDriftResponse,
    dependencies=[Depends(require_api_key)],
)
def get_asset_drift(asset_id: str, db: Session = Depends(get_db)):
    """Compare an asset's latest assessment against its immediately preceding review."""
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found.")
    recent = db.scalars(
        select(Assessment)
        .where(Assessment.asset_id == asset.id)
        .order_by(desc(Assessment.created_at), desc(Assessment.id))
        .limit(2)
    ).all()
    if not recent:
        return AssetDriftResponse(asset_id=asset.id, hostname=asset.hostname, has_baseline=False)

    latest = recent[0]
    latest_map = {
        str(item.get("code")): item for item in (latest.findings or []) if item.get("code")
    }
    if len(recent) < 2:
        return AssetDriftResponse(
            asset_id=asset.id,
            hostname=asset.hostname,
            has_baseline=False,
            latest_assessment_id=latest.id,
            latest_created_at=latest.created_at,
            latest_score=latest.score,
            latest_risk_level=latest.risk_level,
            persisting_count=len(latest_map),
        )

    previous = recent[1]
    previous_map = {
        str(item.get("code")): item for item in (previous.findings or []) if item.get("code")
    }
    new_codes = sorted(set(latest_map) - set(previous_map))
    resolved_codes = sorted(set(previous_map) - set(latest_map))
    persisting_count = len(set(latest_map) & set(previous_map))

    def _to_delta(item: dict) -> DriftFindingItem:
        return DriftFindingItem(
            code=str(item.get("code", "")),
            title=str(item.get("title", item.get("code", ""))),
            severity=str(item.get("severity", "info")).lower(),
            category=str(item.get("category", "security")),
        )

    return AssetDriftResponse(
        asset_id=asset.id,
        hostname=asset.hostname,
        has_baseline=True,
        latest_assessment_id=latest.id,
        latest_created_at=latest.created_at,
        latest_score=latest.score,
        latest_risk_level=latest.risk_level,
        previous_assessment_id=previous.id,
        previous_created_at=previous.created_at,
        previous_score=previous.score,
        previous_risk_level=previous.risk_level,
        score_delta=latest.score - previous.score,
        new_findings=[_to_delta(latest_map[code]) for code in new_codes],
        resolved_findings=[_to_delta(previous_map[code]) for code in resolved_codes],
        persisting_count=persisting_count,
    )


@app.get(
    "/api/v1/assessments/{assessment_id}",
    response_model=AssessmentResponse,
    dependencies=[Depends(require_api_key)],
)
def get_assessment(assessment_id: str, db: Session = Depends(get_db)):
    item = db.get(Assessment, assessment_id)
    if not item:
        raise HTTPException(status_code=404, detail="Assessment not found.")
    return item


@app.get(
    "/api/v1/assessments/{assessment_id}/sarif",
    dependencies=[Depends(require_api_key)],
)
def export_assessment_sarif(assessment_id: str, db: Session = Depends(get_db)):
    """Export a single assessment's findings in OASIS SARIF 2.1.0 format."""
    from app.services.exports import render_sarif

    item = db.get(Assessment, assessment_id)
    if not item:
        raise HTTPException(status_code=404, detail="Assessment not found.")
    sarif_content = render_sarif([item], tool_version=app.version)
    db.add(
        record_audit_event(
            db,
            event_type="data.exported",
            subject=item.target,
            details=f"dataset=assessment; assessment_id={item.id}; findings={len(item.findings or [])}; format=sarif",
        )
    )
    db.commit()
    return Response(
        content=sarif_content,
        media_type="application/sarif+json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="sentinel-assessment-{item.id[:12]}.sarif.json"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.get(
    "/api/v1/assessments/{assessment_id}/report.md",
    dependencies=[Depends(require_api_key)],
)
def export_assessment_markdown(assessment_id: str, db: Session = Depends(get_db)):
    """Export an executive Markdown security posture briefing for one assessment."""
    from app.services.exports import render_markdown_report

    item = db.get(Assessment, assessment_id)
    if not item:
        raise HTTPException(status_code=404, detail="Assessment not found.")
    linked_remediations = db.scalars(
        select(RemediationTask)
        .where(RemediationTask.assessment_id == item.id)
        .order_by(desc(RemediationTask.updated_at))
    ).all()
    mapped_controls = controls_for_findings(item.findings or [])
    report_content = render_markdown_report(
        item,
        controls=mapped_controls,
        remediations=linked_remediations,
        tool_version=app.version,
    )
    db.add(
        record_audit_event(
            db,
            event_type="data.exported",
            subject=item.target,
            details=f"dataset=assessment; assessment_id={item.id}; format=markdown",
        )
    )
    db.commit()
    return Response(
        content=report_content,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="sentinel-report-{item.id[:12]}.md"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.get(
    "/api/v1/assessments/{assessment_id}/report.json",
    dependencies=[Depends(require_api_key)],
)
def export_assessment_json(assessment_id: str, db: Session = Depends(get_db)):
    """Export a structured JSON assessment report with controls and remediations."""
    from app.services.exports import render_json_report

    item = db.get(Assessment, assessment_id)
    if not item:
        raise HTTPException(status_code=404, detail="Assessment not found.")
    linked_remediations = db.scalars(
        select(RemediationTask)
        .where(RemediationTask.assessment_id == item.id)
        .order_by(desc(RemediationTask.updated_at))
    ).all()
    mapped_controls = controls_for_findings(item.findings or [])
    report_content = render_json_report(
        item,
        controls=mapped_controls,
        remediations=linked_remediations,
        tool_version=app.version,
    )
    db.add(
        record_audit_event(
            db,
            event_type="data.exported",
            subject=item.target,
            details=f"dataset=assessment; assessment_id={item.id}; format=json",
        )
    )
    db.commit()
    return Response(
        content=report_content,
        media_type="application/json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="sentinel-report-{item.id[:12]}.json"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.post(
    "/api/v1/assessments",
    response_model=AssessmentResponse,
    dependencies=[Depends(require_api_key)],
)
async def create_assessment(payload: AssessmentRequest, db: Session = Depends(get_db)):
    try:
        result = await assess_domain(
            payload.domain,
            settings.allowed_domain_list,
            timeout=settings.request_timeout_seconds,
        )
    except ScopeViolation as exc:
        db.add(
            record_audit_event(
                db,
                event_type="assessment.denied",
                subject=payload.domain[:253],
                result="denied",
                details=str(exc)[:500],
            )
        )
        db.commit()
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _persist_assessment(db, result)


@app.get(
    "/api/v1/remediations",
    response_model=list[RemediationResponse],
    dependencies=[Depends(require_api_key)],
)
def list_remediations(
    state: str | None = Query(
        default=None, alias="status", pattern="^(open|in_progress|resolved|accepted)$"
    ),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    query = select(RemediationTask).order_by(desc(RemediationTask.updated_at)).limit(limit)
    if state:
        query = query.where(RemediationTask.status == state)
    return db.scalars(query).all()


@app.post(
    "/api/v1/remediations",
    response_model=RemediationResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_api_key)],
)
def create_remediation(payload: RemediationCreate, db: Session = Depends(get_db)):
    assessment = db.get(Assessment, payload.assessment_id)
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found.")
    finding = next(
        (item for item in (assessment.findings or []) if item.get("code") == payload.finding_code),
        None,
    )
    if not finding:
        raise HTTPException(
            status_code=404, detail="Finding code does not exist in the selected assessment."
        )
    item = RemediationTask(
        assessment_id=assessment.id,
        asset_id=assessment.asset_id,
        finding_code=payload.finding_code,
        title=finding.get("title", payload.finding_code),
        severity=finding.get("severity", "medium"),
        assignee=payload.assignee.strip(),
        due_at=payload.due_at,
        notes=payload.notes,
    )
    db.add(item)
    db.flush()
    db.add(
        record_audit_event(
            db,
            event_type="remediation.created",
            subject=assessment.target,
            details=f"task_id={item.id}; finding={item.finding_code}",
        )
    )
    db.commit()
    db.refresh(item)
    return item


_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@app.post(
    "/api/v1/remediations/bulk",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_api_key)],
)
def bulk_create_remediations(payload: BulkRemediationCreateRequest, db: Session = Depends(get_db)):
    """Create remediation tasks for all findings in an assessment meeting min_severity."""
    assessment = db.get(Assessment, payload.assessment_id)
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found.")
    min_rank = _SEVERITY_ORDER.get(payload.min_severity.lower(), 0)
    existing_codes = set(
        db.scalars(
            select(RemediationTask.finding_code).where(
                RemediationTask.assessment_id == assessment.id
            )
        ).all()
    )
    created: list[RemediationTask] = []
    skipped_existing = 0
    seen_codes: set[str] = set()
    for finding in assessment.findings or []:
        code = str(finding.get("code") or "").strip()
        if not code or code in seen_codes:
            continue
        seen_codes.add(code)
        sev = str(finding.get("severity", "info")).lower()
        if _SEVERITY_ORDER.get(sev, 0) < min_rank:
            continue
        if code in existing_codes:
            skipped_existing += 1
            continue
        task = RemediationTask(
            assessment_id=assessment.id,
            asset_id=assessment.asset_id,
            finding_code=code,
            title=str(finding.get("title") or code),
            severity=sev if sev in _SEVERITY_ORDER else "medium",
            assignee=payload.assignee.strip(),
            due_at=payload.due_at,
            notes=payload.notes,
        )
        db.add(task)
        created.append(task)

    if created:
        db.flush()
        db.add(
            record_audit_event(
                db,
                event_type="remediation.bulk_created",
                subject=assessment.target,
                details=(
                    f"assessment_id={assessment.id}; created={len(created)}; "
                    f"skipped_existing={skipped_existing}; min_severity={payload.min_severity}"
                ),
            )
        )
        db.commit()
        for task in created:
            db.refresh(task)

    return {
        "created_count": len(created),
        "skipped_existing_count": skipped_existing,
        "tasks": [
            RemediationResponse.model_validate(task).model_dump(mode="json") for task in created
        ],
    }


@app.patch(
    "/api/v1/remediations/bulk",
    dependencies=[Depends(require_api_key)],
)
def bulk_update_remediations(payload: BulkRemediationUpdateRequest, db: Session = Depends(get_db)):
    """Transition the status of multiple tracked remediation tasks in one atomic operation."""
    unique_ids = list(dict.fromkeys(tid.strip() for tid in payload.task_ids if tid.strip()))
    if not unique_ids:
        raise HTTPException(status_code=422, detail="At least one remediation task ID is required.")
    items = db.scalars(select(RemediationTask).where(RemediationTask.id.in_(unique_ids))).all()
    now = datetime.now(UTC)
    updated: list[RemediationTask] = []
    for item in items:
        if item.status != payload.status:
            item.status = payload.status
            item.updated_at = now
            updated.append(item)

    if updated:
        db.add(
            record_audit_event(
                db,
                event_type="remediation.bulk_updated",
                subject=f"{len(updated)}-tasks",
                details=f"status={payload.status}; updated={len(updated)}; requested={len(unique_ids)}",
            )
        )
        db.commit()

    return {
        "updated_count": len(updated),
        "matched_count": len(items),
        "status": payload.status,
    }


@app.patch(
    "/api/v1/remediations/{task_id}",
    response_model=RemediationResponse,
    dependencies=[Depends(require_api_key)],
)
def update_remediation(task_id: str, payload: RemediationUpdate, db: Session = Depends(get_db)):
    item = db.get(RemediationTask, task_id)
    if not item:
        raise HTTPException(status_code=404, detail="Remediation task not found.")
    changes = payload.model_dump(exclude_unset=True)
    for key, value in changes.items():
        if key == "assignee" and value is not None:
            value = value.strip()
        setattr(item, key, value)
    item.updated_at = datetime.now(UTC)
    db.add(
        record_audit_event(
            db,
            event_type="remediation.updated",
            subject=item.finding_code,
            details=f"task_id={item.id}; changed_fields={','.join(sorted(changes))}; status={item.status}",
        )
    )
    db.commit()
    db.refresh(item)
    return item


@app.delete(
    "/api/v1/remediations/{task_id}",
    dependencies=[Depends(require_api_key)],
)
def delete_remediation(task_id: str, db: Session = Depends(get_db)):
    """Delete a remediation task and record the removal in the audit journal."""
    item = db.get(RemediationTask, task_id)
    if not item:
        raise HTTPException(status_code=404, detail="Remediation task not found.")
    task_code = item.finding_code
    deleted_id = item.id
    db.delete(item)
    db.flush()
    db.add(
        record_audit_event(
            db,
            event_type="remediation.deleted",
            subject=task_code,
            details=f"task_id={deleted_id}",
        )
    )
    db.commit()
    return {"id": deleted_id, "finding_code": task_code, "status": "deleted"}


@app.get("/api/v1/controls", dependencies=[Depends(require_api_key)])
def read_control_catalog(db: Session = Depends(get_db)):
    assessments = db.scalars(
        select(Assessment).order_by(desc(Assessment.created_at)).limit(100)
    ).all()
    findings = [finding for assessment in assessments for finding in (assessment.findings or [])]
    return {
        "catalog": CONTROL_CATALOG,
        "assessment_count": len(assessments),
        "controls": controls_for_findings(findings),
        "note": "Operational control mapping only; this is not a regulatory certification or audit opinion.",
    }


@app.post("/api/v1/secrets/scan", dependencies=[Depends(require_api_key)])
def scan_submitted_text(payload: SecretScanRequest, db: Session = Depends(get_db)):
    """Scan a bounded text payload; never persist or echo the submitted source."""
    findings = scan_text(payload.content)
    byte_count = len(payload.content.encode("utf-8"))
    db.add(
        record_audit_event(
            db,
            event_type="secrets.scan",
            subject="inline-text",
            details=f"input_bytes={byte_count}; findings={len(findings)}; source_persisted=false",
        )
    )
    db.commit()
    return {
        "findings": findings,
        "finding_count": len(findings),
        "input_bytes": byte_count,
        "source_persisted": False,
        "redaction_policy": "Matched values are never returned; only a short SHA-256 fingerprint is disclosed.",
    }


@app.get("/api/v1/audit/integrity", dependencies=[Depends(require_api_key)])
def audit_integrity(db: Session = Depends(get_db)):
    return verify_audit_chain(db)


@app.get("/api/v1/audit", dependencies=[Depends(require_api_key)])
def list_audit_events(
    limit: int = Query(default=50, ge=1, le=200),
    event_type: str | None = Query(default=None, max_length=64),
    subject: str | None = Query(default=None, max_length=120),
    db: Session = Depends(get_db),
):
    statement = select(AuditEvent).order_by(
        desc(AuditEvent.sequence_no), desc(AuditEvent.created_at)
    )
    if event_type and event_type.strip():
        clean_type = (
            event_type.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        )
        statement = statement.where(AuditEvent.event_type.like(f"{clean_type}%", escape="\\"))
    if subject and subject.strip():
        clean_subj = subject.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        statement = statement.where(AuditEvent.subject.ilike(f"%{clean_subj}%", escape="\\"))
    events = db.scalars(statement.limit(limit)).all()
    return [
        {
            "id": event.id,
            "event_type": event.event_type,
            "subject": event.subject,
            "result": event.result,
            "details": event.details,
            "sequence_no": event.sequence_no,
            "previous_hash": event.previous_hash,
            "event_hash": event.event_hash,
            "created_at": event.created_at,
        }
        for event in events
    ]


@app.get("/api/v1/security/summary", dependencies=[Depends(require_api_key)])
def security_telemetry_summary(db: Session = Depends(get_db)):
    """Aggregate retained defensive security signals by severity, rule and source IP."""
    events = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.event_type.like("security.%"))
        .order_by(desc(AuditEvent.created_at), desc(AuditEvent.sequence_no))
        .limit(1000)
    ).all()
    now = datetime.now(UTC)
    cutoff_24h = now - timedelta(hours=24)
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_rule: Counter[str] = Counter()
    by_source: Counter[str] = Counter()
    last_24h = 0

    for event in events:
        created = event.created_at
        if created is not None:
            aware = (
                created.replace(tzinfo=UTC) if created.tzinfo is None else created.astimezone(UTC)
            )
            if aware >= cutoff_24h:
                last_24h += 1
        try:
            details = json.loads(event.details)
        except (TypeError, ValueError):
            details = {}
        sev = str(details.get("severity", event.result)).lower()
        if sev in by_severity:
            by_severity[sev] += 1
        rule = str(details.get("rule_id") or event.event_type)
        by_rule[rule] += 1
        source = event.subject or "unknown"
        by_source[source] += 1

    return {
        "total_events": len(events),
        "last_24h_events": last_24h,
        "by_severity": by_severity,
        "by_rule": [{"rule_id": rule, "count": count} for rule, count in by_rule.most_common(10)],
        "top_sources": [
            {"source_ip": ip, "count": count} for ip, count in by_source.most_common(8)
        ],
    }


@app.post("/api/v1/security/webhook/test", dependencies=[Depends(require_api_key)])
async def test_security_webhook(db: Session = Depends(get_db)):
    """Trigger a signed test alert through the DNS-pinned webhook pipeline."""
    if not settings.security_alert_webhook_url or not settings.security_alert_webhook_secret:
        raise HTTPException(
            status_code=400,
            detail="Security alert webhook URL and signing secret are not configured.",
        )
    now = datetime.now(UTC)
    payload = {
        "event_type": "security.webhook_test",
        "rule_id": "WEBHOOK_TEST",
        "severity": "info",
        "observed_at": now.isoformat(),
        "service": "sentinel-api",
        "version": app.version,
    }
    delivered = False
    error_class: str | None = None
    try:
        await deliver_security_webhook(
            settings.security_alert_webhook_url,
            settings.security_alert_webhook_secret,
            payload,
        )
        delivered = True
    except (httpx.HTTPError, ValueError) as exc:
        error_class = type(exc).__name__

    db.add(
        record_audit_event(
            db,
            event_type="webhook.tested",
            subject="alert-webhook",
            result="success" if delivered else "failed",
            details=f"delivered={str(delivered).lower()}"
            + (f"; error_type={error_class}" if error_class else ""),
        )
    )
    db.commit()
    return {
        "delivered": delivered,
        "tested_at": now.isoformat(),
        "detail": (
            "Signed test webhook delivered to the validated public endpoint."
            if delivered
            else f"Webhook delivery failed ({error_class}). Verify HTTPS reachability and public DNS resolution."
        ),
    }


@app.get("/api/v1/system/diagnostics", dependencies=[Depends(require_api_key)])
def system_diagnostics(request: Request, db: Session = Depends(get_db)):
    """Return non-sensitive live operational health and subsystem diagnostics."""
    started = time.perf_counter()
    db.execute(text("SELECT 1"))
    db_latency_ms = round((time.perf_counter() - started) * 1000, 2)
    dialect = db.get_bind().dialect.name

    migration_current: str | None = None
    migration_head: str | None = None
    try:
        from alembic.config import Config
        from alembic.runtime.migration import MigrationContext
        from alembic.script import ScriptDirectory

        migration_config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
        migration_head = ScriptDirectory.from_config(migration_config).get_current_head()
        migration_current = MigrationContext.configure(db.connection()).get_current_revision()
    except Exception:
        migration_current = None

    job_rows = db.execute(
        select(AssessmentJob.status, func.count()).group_by(AssessmentJob.status)
    ).all()
    job_counts = {str(state): int(count) for state, count in job_rows}

    now = datetime.now(UTC)
    expiring_cutoff = now + timedelta(days=14)
    total_creds = db.scalar(select(func.count()).select_from(ApiCredential)) or 0
    active_creds = (
        db.scalar(
            select(func.count())
            .select_from(ApiCredential)
            .where(
                ApiCredential.revoked_at.is_(None),
                (ApiCredential.expires_at.is_(None)) | (ApiCredential.expires_at > now),
            )
        )
        or 0
    )
    expiring_creds = (
        db.scalar(
            select(func.count())
            .select_from(ApiCredential)
            .where(
                ApiCredential.revoked_at.is_(None),
                ApiCredential.expires_at.is_not(None),
                ApiCredential.expires_at > now,
                ApiCredential.expires_at <= expiring_cutoff,
            )
        )
        or 0
    )
    overdue_remediations = (
        db.scalar(
            select(func.count())
            .select_from(RemediationTask)
            .where(
                RemediationTask.status.in_(("open", "in_progress")),
                RemediationTask.due_at.is_not(None),
                RemediationTask.due_at < now,
            )
        )
        or 0
    )
    expired_assets = (
        db.scalar(
            select(func.count())
            .select_from(Asset)
            .where(Asset.status == "active", Asset.authorization_expires_at <= now)
        )
        or 0
    )
    limiter = getattr(request.app.state, "rate_limiter", None)
    webhook_configured = bool(
        settings.security_alert_webhook_url and settings.security_alert_webhook_secret
    )
    chain = verify_audit_chain(db)

    return {
        "service": "sentinel-api",
        "version": app.version,
        "environment": settings.environment,
        "process_role": settings.process_role,
        "timestamp": now.isoformat(),
        "database": {
            "status": "ok",
            "dialect": dialect,
            "latency_ms": db_latency_ms,
            "migration_current": migration_current,
            "migration_head": migration_head,
            "migrations_synced": bool(migration_current and migration_current == migration_head),
        },
        "rate_limiter": {
            "status": "active" if limiter is not None else "disabled",
            "backend": "redis" if limiter is not None else "none",
            "window_seconds": settings.rate_limit_window_seconds,
            "max_pending_jobs": settings.max_pending_assessment_jobs,
        },
        "webhook": {
            "configured": webhook_configured,
            "dns_pinned": True,
            "tls_minimum": "TLSv1.2",
        },
        "credentials": {
            "total": total_creds,
            "active": active_creds,
            "expiring_within_14d": expiring_creds,
        },
        "jobs": job_counts,
        "governance": {
            "authorized_domains_count": len(settings.allowed_domain_list),
            "authorized_domains": settings.allowed_domain_list,
            "expired_active_assets": expired_assets,
            "overdue_remediations": overdue_remediations,
            "request_timeout_seconds": settings.request_timeout_seconds,
            "max_assessment_records": settings.max_assessment_records,
        },
        "audit_chain": {
            "integrity_valid": chain["integrity_valid"],
            "verification_status": chain["verification_status"],
            "total_events": chain["total_events"],
            "sealed_events": chain["sealed_events"],
        },
    }


@app.get("/api/v1/security/events", dependencies=[Depends(require_api_key)])
def list_security_events(
    limit: int = Query(default=50, ge=1, le=200),
    severity: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
    db: Session = Depends(get_db),
):
    """List sanitized runtime intrusion signals from the hash-linked audit journal."""
    statement = (
        select(AuditEvent)
        .where(AuditEvent.event_type.like("security.%"))
        .order_by(desc(AuditEvent.created_at), desc(AuditEvent.sequence_no))
    )
    if severity:
        statement = statement.where(AuditEvent.result == severity)
    events = db.scalars(statement.limit(limit)).all()
    results = []
    for event in events:
        try:
            details = json.loads(event.details)
        except (TypeError, ValueError):
            details = {}
        effective_severity = details.get("severity", event.result)
        if severity and effective_severity != severity:
            continue
        results.append(
            {
                "id": event.id,
                "event_type": event.event_type,
                "severity": effective_severity,
                "source_ip": event.subject,
                "details": details,
                "sequence_no": event.sequence_no,
                "event_hash": event.event_hash,
                "created_at": event.created_at,
            }
        )
    return results


@app.get("/api/v1/metrics", dependencies=[Depends(require_api_key)])
def prometheus_metrics(db: Session = Depends(get_db)):
    """Expose non-sensitive operational telemetry in Prometheus text exposition format."""
    from app.services.exports import render_prometheus_metrics

    started = time.perf_counter()
    db.execute(text("SELECT 1"))
    db_latency_ms = (time.perf_counter() - started) * 1000.0

    migrations_synced = False
    try:
        from alembic.config import Config
        from alembic.runtime.migration import MigrationContext
        from alembic.script import ScriptDirectory

        migration_config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
        head = ScriptDirectory.from_config(migration_config).get_current_head()
        current = MigrationContext.configure(db.connection()).get_current_revision()
        migrations_synced = bool(current and current == head)
    except Exception:
        migrations_synced = False

    now = datetime.now(UTC)
    cutoff_14d = now + timedelta(days=14)
    cutoff_24h = now - timedelta(hours=24)

    asset_counts = {
        str(k): int(v)
        for k, v in db.execute(select(Asset.status, func.count()).group_by(Asset.status)).all()
    }
    expired_active_assets = (
        db.scalar(
            select(func.count())
            .select_from(Asset)
            .where(Asset.status == "active", Asset.authorization_expires_at <= now)
        )
        or 0
    )
    expiring_assets_14d = (
        db.scalar(
            select(func.count())
            .select_from(Asset)
            .where(
                Asset.status == "active",
                Asset.authorization_expires_at > now,
                Asset.authorization_expires_at <= cutoff_14d,
            )
        )
        or 0
    )

    assessments_total = db.scalar(select(func.count()).select_from(Assessment)) or 0
    recent_assessments = db.scalars(
        select(Assessment).order_by(desc(Assessment.created_at)).limit(500)
    ).all()
    latest_by_target: dict[str, Assessment] = {}
    for item in recent_assessments:
        if item.target not in latest_by_target:
            latest_by_target[item.target] = item
    latest_list = list(latest_by_target.values())
    avg_score = (
        sum(int(item.score) for item in latest_list) / len(latest_list) if latest_list else 0.0
    )
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for item in latest_list:
        for finding in item.findings or []:
            sev = str(finding.get("severity", "info")).lower()
            if sev in severity_counts:
                severity_counts[sev] += 1

    remediation_counts = {
        str(k): int(v)
        for k, v in db.execute(
            select(RemediationTask.status, func.count()).group_by(RemediationTask.status)
        ).all()
    }
    overdue_remediations = (
        db.scalar(
            select(func.count())
            .select_from(RemediationTask)
            .where(
                RemediationTask.status.in_(("open", "in_progress")),
                RemediationTask.due_at.is_not(None),
                RemediationTask.due_at < now,
            )
        )
        or 0
    )
    job_counts = {
        str(k): int(v)
        for k, v in db.execute(
            select(AssessmentJob.status, func.count()).group_by(AssessmentJob.status)
        ).all()
    }
    active_credentials = (
        db.scalar(
            select(func.count())
            .select_from(ApiCredential)
            .where(
                ApiCredential.revoked_at.is_(None),
                (ApiCredential.expires_at.is_(None)) | (ApiCredential.expires_at > now),
            )
        )
        or 0
    )
    expiring_credentials_14d = (
        db.scalar(
            select(func.count())
            .select_from(ApiCredential)
            .where(
                ApiCredential.revoked_at.is_(None),
                ApiCredential.expires_at.is_not(None),
                ApiCredential.expires_at > now,
                ApiCredential.expires_at <= cutoff_14d,
            )
        )
        or 0
    )
    security_events_24h = (
        db.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(AuditEvent.event_type.like("security.%"), AuditEvent.created_at >= cutoff_24h)
        )
        or 0
    )
    chain = verify_audit_chain(db)

    body = render_prometheus_metrics(
        version=app.version,
        environment=settings.environment,
        db_latency_ms=db_latency_ms,
        migrations_synced=migrations_synced,
        asset_counts=asset_counts,
        expired_active_assets=int(expired_active_assets),
        expiring_assets_14d=int(expiring_assets_14d),
        assessments_total=int(assessments_total),
        average_risk_score=avg_score,
        severity_counts=severity_counts,
        remediation_counts=remediation_counts,
        overdue_remediations=int(overdue_remediations),
        job_counts=job_counts,
        active_credentials=int(active_credentials),
        expiring_credentials_14d=int(expiring_credentials_14d),
        security_events_24h=int(security_events_24h),
        audit_chain_valid=bool(chain["integrity_valid"]),
        audit_events_total=int(chain["total_events"]),
    )
    return Response(
        content=body,
        media_type="text/plain; version=0.0.4; charset=utf-8",
        headers={
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.get("/api/v1/exports/portfolio.md", dependencies=[Depends(require_api_key)])
def export_portfolio_markdown(db: Session = Depends(get_db)):
    """Export an organization-wide executive Markdown security posture briefing."""
    from app.services.exports import render_portfolio_markdown_report

    assets = db.scalars(select(Asset).order_by(Asset.hostname).limit(5000)).all()
    assessments = db.scalars(
        select(Assessment).order_by(desc(Assessment.created_at)).limit(500)
    ).all()
    remediations = db.scalars(
        select(RemediationTask).order_by(desc(RemediationTask.updated_at)).limit(2000)
    ).all()
    all_findings = [f for item in assessments for f in (item.findings or [])]
    mapped_controls = controls_for_findings(all_findings)
    chain = verify_audit_chain(db)
    content = render_portfolio_markdown_report(
        assets,
        assessments,
        remediations,
        mapped_controls,
        chain,
        tool_version=app.version,
    )
    db.add(
        record_audit_event(
            db,
            event_type="data.exported",
            subject="portfolio",
            details=f"dataset=portfolio; assets={len(assets)}; assessments={len(assessments)}; format=markdown",
        )
    )
    db.commit()
    return Response(
        content=content,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="sentinel-portfolio-briefing.md"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.get("/api/v1/exports/findings.sarif", dependencies=[Depends(require_api_key)])
def export_findings_sarif(
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    """Export retained assessment findings in OASIS SARIF 2.1.0 JSON format."""
    from app.services.exports import render_sarif

    items = db.scalars(select(Assessment).order_by(desc(Assessment.created_at)).limit(limit)).all()
    sarif_content = render_sarif(items, tool_version=app.version)
    total_findings = sum(len(item.findings or []) for item in items)
    db.add(
        record_audit_event(
            db,
            event_type="data.exported",
            subject="findings",
            details=f"dataset=findings; assessments={len(items)}; findings={total_findings}; format=sarif",
        )
    )
    db.commit()
    return Response(
        content=sarif_content,
        media_type="application/sarif+json; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="sentinel-findings.sarif.json"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.get("/api/v1/exports/{dataset}.csv", dependencies=[Depends(require_api_key)])
def export_dataset(dataset: str, db: Session = Depends(get_db)):
    """Export a bounded operational dataset; spreadsheet formula payloads are neutralized."""
    from app.services.exports import render_csv

    if dataset not in {"assets", "assessments", "findings", "remediations", "audit", "security"}:
        raise HTTPException(status_code=404, detail="Unknown export dataset.")

    if dataset == "assets":
        items = db.scalars(select(Asset).order_by(Asset.hostname).limit(5000)).all()
        headers = [
            "id",
            "hostname",
            "name",
            "owner",
            "environment",
            "criticality",
            "status",
            "authorization_expires_at",
            "authorization_reference",
            "tags",
            "created_at",
        ]
        rows = [
            [
                item.id,
                item.hostname,
                item.name,
                item.owner,
                item.environment,
                item.criticality,
                item.status,
                item.authorization_expires_at.isoformat(),
                item.authorization_reference,
                ", ".join(item.tags or []),
                item.created_at.isoformat(),
            ]
            for item in items
        ]
    elif dataset == "assessments":
        items = db.scalars(
            select(Assessment).order_by(desc(Assessment.created_at)).limit(5000)
        ).all()
        headers = [
            "id",
            "asset_id",
            "target",
            "status",
            "score",
            "risk_level",
            "finding_count",
            "created_at",
        ]
        rows = [
            [
                item.id,
                item.asset_id,
                item.target,
                item.status,
                item.score,
                item.risk_level,
                len(item.findings or []),
                item.created_at.isoformat(),
            ]
            for item in items
        ]
    elif dataset == "findings":
        items = db.scalars(
            select(Assessment).order_by(desc(Assessment.created_at)).limit(1000)
        ).all()
        headers = [
            "assessment_id",
            "asset_id",
            "target",
            "finding_code",
            "title",
            "severity",
            "category",
            "confidence",
            "description",
            "recommendation",
            "observed_at",
        ]
        rows = [
            [
                item.id,
                item.asset_id,
                item.target,
                finding.get("code", ""),
                finding.get("title", ""),
                finding.get("severity", ""),
                finding.get("category", ""),
                finding.get("confidence", ""),
                finding.get("description", ""),
                finding.get("recommendation", ""),
                item.created_at.isoformat(),
            ]
            for item in items
            for finding in (item.findings or [])
        ][:10000]
    elif dataset == "remediations":
        items = db.scalars(
            select(RemediationTask).order_by(desc(RemediationTask.updated_at)).limit(5000)
        ).all()
        headers = [
            "id",
            "assessment_id",
            "asset_id",
            "finding_code",
            "title",
            "severity",
            "assignee",
            "status",
            "due_at",
            "notes",
            "created_at",
            "updated_at",
        ]
        rows = [
            [
                item.id,
                item.assessment_id,
                item.asset_id,
                item.finding_code,
                item.title,
                item.severity,
                item.assignee,
                item.status,
                item.due_at.isoformat() if item.due_at else "",
                item.notes,
                item.created_at.isoformat(),
                item.updated_at.isoformat(),
            ]
            for item in items
        ]
    elif dataset == "security":
        items = db.scalars(
            select(AuditEvent)
            .where(AuditEvent.event_type.like("security.%"))
            .order_by(desc(AuditEvent.created_at), desc(AuditEvent.sequence_no))
            .limit(5000)
        ).all()
        headers = [
            "sequence_no",
            "id",
            "event_type",
            "severity",
            "source_ip",
            "details",
            "event_hash",
            "created_at",
        ]
        rows = [
            [
                item.sequence_no,
                item.id,
                item.event_type,
                item.result,
                item.subject,
                item.details,
                item.event_hash,
                item.created_at.isoformat(),
            ]
            for item in items
        ]
    else:
        items = db.scalars(select(AuditEvent).order_by(AuditEvent.sequence_no).limit(5000)).all()
        headers = [
            "sequence_no",
            "id",
            "event_type",
            "subject",
            "result",
            "details",
            "previous_hash",
            "event_hash",
            "created_at",
        ]
        rows = [
            [
                item.sequence_no,
                item.id,
                item.event_type,
                item.subject,
                item.result,
                item.details,
                item.previous_hash,
                item.event_hash,
                item.created_at.isoformat(),
            ]
            for item in items
        ]

    csv_content = render_csv(headers, rows)
    db.add(
        record_audit_event(
            db,
            event_type="data.exported",
            subject=dataset,
            details=f"dataset={dataset}; rows={len(rows)}; format=csv",
        )
    )
    db.commit()
    return Response(
        content=csv_content,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="sentinel-{dataset}.csv"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
