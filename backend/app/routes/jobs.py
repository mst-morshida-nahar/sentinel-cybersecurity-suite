import hashlib
import re
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response, status
from sqlalchemy import desc, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth import require_api_key
from app.config import get_settings
from app.database import get_db
from app.models import AssessmentJob, Asset
from app.schemas import AssessmentJobCreate, AssessmentJobResponse, BulkJobEnqueueRequest
from app.services.audit import record_audit_event
from app.services.jobs import enqueue_assessment_job, request_job_cancel, retry_job
from app.services.scope import ScopeViolation, authorize_domain

router = APIRouter(prefix="/api/v1")
settings = get_settings()
_IDEMPOTENCY_PATTERN = re.compile(r"^[\x21-\x7e]{8,128}$")
# Distinct from worker.WORKER_TICK_LOCK_KEY (0x53454E54494E454C) so a long-running
# scheduled tick never blocks API job enqueue/retry transactions.
JOB_QUEUE_ADMISSION_LOCK_KEY = 0x53454E54494E454D


def _aware_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _ensure_asset_authorization(asset: Asset) -> None:
    if asset.status != "active":
        raise HTTPException(status_code=409, detail="Asset is not active.")
    if _aware_utc(asset.authorization_expires_at) <= datetime.now(UTC):
        raise HTTPException(
            status_code=403,
            detail="Asset authorization has expired. Renew its authorization record before queueing.",
        )
    try:
        authorize_domain(asset.hostname, settings.allowed_domain_list)
    except ScopeViolation as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _get_job_for_update(db: Session, job_id: str) -> AssessmentJob:
    item = db.scalar(select(AssessmentJob).where(AssessmentJob.id == job_id).with_for_update())
    if item is None:
        raise HTTPException(status_code=404, detail="Assessment job not found.")
    return item


def _acquire_queue_admission_lock(db: Session) -> None:
    if db.get_bind().dialect.name == "postgresql":
        db.execute(
            text("SELECT pg_advisory_xact_lock(:lock_id)"),
            {"lock_id": JOB_QUEUE_ADMISSION_LOCK_KEY},
        )


def _ensure_queue_capacity(db: Session) -> None:
    pending_jobs = (
        db.scalar(
            select(func.count())
            .select_from(AssessmentJob)
            .where(AssessmentJob.status.in_(("queued", "running", "cancel_requested")))
        )
        or 0
    )
    if pending_jobs >= settings.max_pending_assessment_jobs:
        raise HTTPException(
            status_code=429,
            detail="Assessment queue is at capacity. Retry later.",
            headers={"Retry-After": str(settings.rate_limit_window_seconds)},
        )


def _record_job_event(db: Session, event_type: str, job: AssessmentJob, result: str = "success"):
    db.add(
        record_audit_event(
            db,
            event_type=event_type,
            subject=job.target,
            result=result,
            details=f"job_id={job.id}; asset_id={job.asset_id or 'unavailable'}; attempts={job.attempts}",
        )
    )


@router.post(
    "/assessment-jobs",
    response_model=AssessmentJobResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(require_api_key)],
)
def create_assessment_job(
    payload: AssessmentJobCreate,
    response: Response,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    db: Session = Depends(get_db),
):
    asset = db.get(Asset, payload.asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found.")
    _ensure_asset_authorization(asset)

    digest = None
    if idempotency_key is not None:
        if not _IDEMPOTENCY_PATTERN.fullmatch(idempotency_key):
            raise HTTPException(
                status_code=422,
                detail="Idempotency-Key must contain 8–128 visible ASCII characters.",
            )
        digest = hashlib.sha256(idempotency_key.encode("ascii")).hexdigest()

    try:
        # Serialize admission checks across API instances so concurrent requests
        # cannot all observe the same free queue slot and exceed the global cap.
        _acquire_queue_admission_lock(db)

        # Check idempotency only after acquiring the admission lock. A retry of an
        # existing request must remain successful even when the queue is full.
        if digest:
            existing = db.scalar(
                select(AssessmentJob).where(AssessmentJob.idempotency_key_hash == digest)
            )
            if existing is not None:
                if existing.asset_id != asset.id:
                    raise HTTPException(
                        status_code=409,
                        detail="Idempotency-Key was already used for a different asset.",
                    )
                response.status_code = status.HTTP_200_OK
                return existing

        _ensure_queue_capacity(db)

        item = enqueue_assessment_job(
            db,
            asset,
            scheduled_for=payload.scheduled_for,
            idempotency_digest=digest,
            existing_ok=False,
        )
        _record_job_event(db, "assessment.job.queued", item)
        db.commit()
        db.refresh(item)
        return item
    except IntegrityError as exc:
        db.rollback()
        if digest:
            existing = db.scalar(
                select(AssessmentJob).where(AssessmentJob.idempotency_key_hash == digest)
            )
            if existing is not None:
                if existing.asset_id != asset.id:
                    raise HTTPException(
                        status_code=409,
                        detail="Idempotency-Key was already used for a different asset.",
                    ) from exc
                response.status_code = status.HTTP_200_OK
                return existing
        raise HTTPException(
            status_code=409, detail="Assessment job could not be enqueued."
        ) from exc


@router.get(
    "/assessment-jobs",
    response_model=list[AssessmentJobResponse],
    dependencies=[Depends(require_api_key)],
)
def list_assessment_jobs(
    state: Literal[
        "queued", "running", "cancel_requested", "succeeded", "failed", "cancelled", "dead_letter"
    ]
    | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    query = select(AssessmentJob).order_by(desc(AssessmentJob.created_at)).limit(limit)
    if state:
        query = query.where(AssessmentJob.status == state)
    return db.scalars(query).all()


@router.get(
    "/assessment-jobs/{job_id}",
    response_model=AssessmentJobResponse,
    dependencies=[Depends(require_api_key)],
)
def get_assessment_job(job_id: str, db: Session = Depends(get_db)):
    item = db.get(AssessmentJob, job_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Assessment job not found.")
    return item


@router.post(
    "/assessment-jobs/{job_id}/cancel",
    response_model=AssessmentJobResponse,
    dependencies=[Depends(require_api_key)],
)
def cancel_assessment_job(job_id: str, db: Session = Depends(get_db)):
    item = _get_job_for_update(db, job_id)
    if item.status in ("succeeded", "failed", "dead_letter"):
        raise HTTPException(
            status_code=409, detail="A terminal assessment job cannot be cancelled."
        )
    previous = item.status
    request_job_cancel(db, item)
    if item.status != previous:
        event_type = (
            "assessment.job.cancelled"
            if item.status == "cancelled"
            else "assessment.job.cancel_requested"
        )
        _record_job_event(db, event_type, item)
    db.commit()
    db.refresh(item)
    return item


@router.post(
    "/assessment-jobs/{job_id}/retry",
    response_model=AssessmentJobResponse,
    dependencies=[Depends(require_api_key)],
)
def retry_assessment_job(job_id: str, db: Session = Depends(get_db)):
    _acquire_queue_admission_lock(db)
    item = _get_job_for_update(db, job_id)
    if item.asset_id is None:
        raise HTTPException(status_code=409, detail="The original asset is no longer available.")
    asset = db.get(Asset, item.asset_id)
    if asset is None:
        raise HTTPException(status_code=409, detail="The original asset is no longer available.")
    _ensure_asset_authorization(asset)
    if item.status in ("failed", "dead_letter"):
        _ensure_queue_capacity(db)
    try:
        retry_job(db, item)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _record_job_event(db, "assessment.job.retry_scheduled", item)
    db.commit()
    db.refresh(item)
    return item


@router.post(
    "/assessment-jobs/enqueue-all",
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(require_api_key)],
)
def enqueue_all_active_assessment_jobs(
    payload: BulkJobEnqueueRequest | None = None,
    db: Session = Depends(get_db),
):
    """Queue passive posture assessments for all active, authorized assets without duplicates."""
    req = payload or BulkJobEnqueueRequest()
    now = datetime.now(UTC)

    _acquire_queue_admission_lock(db)

    query = select(Asset).where(Asset.status == "active").order_by(Asset.hostname)
    if req.environment:
        query = query.where(Asset.environment == req.environment)
    candidates = db.scalars(query).all()

    eligible: list[Asset] = []
    skipped_unauthorized = 0
    for asset in candidates:
        if _aware_utc(asset.authorization_expires_at) <= now:
            skipped_unauthorized += 1
            continue
        try:
            authorize_domain(asset.hostname, settings.allowed_domain_list)
        except (ScopeViolation, ValueError):
            skipped_unauthorized += 1
            continue
        eligible.append(asset)

    in_flight_rows = db.scalars(
        select(AssessmentJob.asset_id).where(
            AssessmentJob.status.in_(("queued", "running", "cancel_requested")),
            AssessmentJob.asset_id.is_not(None),
        )
    ).all()
    in_flight_ids = set(in_flight_rows)
    pending_count = (
        db.scalar(
            select(func.count())
            .select_from(AssessmentJob)
            .where(AssessmentJob.status.in_(("queued", "running", "cancel_requested")))
        )
        or 0
    )
    available_slots = max(0, settings.max_pending_assessment_jobs - int(pending_count))

    created_jobs: list[AssessmentJob] = []
    skipped_in_flight = 0
    skipped_capacity = 0
    for asset in eligible:
        if asset.id in in_flight_ids:
            skipped_in_flight += 1
            continue
        if len(created_jobs) >= available_slots:
            skipped_capacity += 1
            continue
        job = enqueue_assessment_job(
            db,
            asset,
            scheduled_for=req.scheduled_for,
            idempotency_digest=None,
            existing_ok=False,
        )
        created_jobs.append(job)
        in_flight_ids.add(asset.id)

    if created_jobs:
        db.add(
            record_audit_event(
                db,
                event_type="assessment.job.bulk_queued",
                subject=req.environment or "all-environments",
                details=(
                    f"queued={len(created_jobs)}; skipped_in_flight={skipped_in_flight}; "
                    f"skipped_unauthorized={skipped_unauthorized}; skipped_capacity={skipped_capacity}"
                ),
            )
        )
        db.commit()
        for job in created_jobs:
            db.refresh(job)

    return {
        "queued_count": len(created_jobs),
        "skipped_in_flight_count": skipped_in_flight,
        "skipped_unauthorized_count": skipped_unauthorized,
        "skipped_capacity_count": skipped_capacity,
        "jobs": [
            AssessmentJobResponse.model_validate(job).model_dump(mode="json")
            for job in created_jobs
        ],
    }


@router.post(
    "/assessment-jobs/run-next",
    dependencies=[Depends(require_api_key)],
)
async def run_next_assessment_job(db: Session = Depends(get_db)):
    """Execute one due queued assessment job under the worker single-flight lock."""
    from app.worker import process_one_job

    # Release any read transaction opened during authentication before the worker
    # opens its own session, avoiding SQLite lock contention and stale snapshots.
    db.rollback()
    processed_job_id = await process_one_job()
    if processed_job_id is None:
        return {"processed": False, "job": None}

    db.expire_all()
    item = db.get(AssessmentJob, processed_job_id)
    if item is not None:
        _record_job_event(db, "assessment.job.manual_tick", item)
        db.commit()
        db.refresh(item)
    return {
        "processed": True,
        "job": AssessmentJobResponse.model_validate(item).model_dump(mode="json") if item else None,
    }
