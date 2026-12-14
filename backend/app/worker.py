import asyncio
import contextlib
import logging
import time
from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import SessionLocal, engine, set_tenant_context
from app.models import AssessmentJob, Asset, LEGACY_TENANT_ID, Tenant
from app.services.assessment_store import add_assessment_result
from app.services.audit import record_audit_event
from app.services.jobs import (
    claim_next_job,
    fail_job_attempt,
    fail_job_permanently,
    finish_cancelled_job,
    heartbeat_job,
)
from app.services.posture import assess_domain
from app.services.scope import ScopeViolation, authorize_domain

LOGGER = logging.getLogger("sentinel.worker")
POLL_SECONDS = 1.0
HEARTBEAT_SECONDS = 10.0
LEASE_SECONDS = 60


class PermanentJobError(Exception):
    """An assessment cannot run because authorization or registered scope is invalid."""


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _active_tenant_ids() -> list[str]:
    """Read tenant scheduling scope from the trusted registry, never from a job payload."""
    with SessionLocal() as db:
        return list(
            db.scalars(
                select(Tenant.id)
                .where(Tenant.status == "active")
                .order_by(Tenant.id)
            ).all()
        )


def _rotated_tenant_ids(
    tenant_ids: list[str],
    *,
    minute_bucket: int | None = None,
) -> list[str]:
    """Rotate the first tenant by minute so one busy workspace cannot starve others."""
    if not tenant_ids:
        return []
    bucket = (
        int(datetime.now(UTC).timestamp() // 60)
        if minute_bucket is None
        else minute_bucket
    )
    offset = bucket % len(tenant_ids)
    return tenant_ids[offset:] + tenant_ids[:offset]


def validate_job_asset(
    db: Session,
    job: AssessmentJob,
    allowed_domains: list[str],
    now: datetime | None = None,
    asset_override: Asset | None = None,
) -> Asset:
    if not job.asset_id:
        raise PermanentJobError("The registered asset is no longer available.")
    asset = asset_override or db.get(Asset, job.asset_id)
    if asset is None:
        raise PermanentJobError("The registered asset is no longer available.")
    if asset.status != "active":
        raise PermanentJobError("The registered asset is not active.")
    current = _utc(now or datetime.now(UTC))
    if _utc(asset.authorization_expires_at) <= current:
        raise PermanentJobError("The asset authorization has expired.")
    if asset.hostname != job.target:
        raise PermanentJobError("The job target no longer matches the registered asset.")
    try:
        authorize_domain(job.target, allowed_domains)
    except (ScopeViolation, ValueError) as exc:
        raise PermanentJobError(
            "The job target is no longer in the authorized domain scope."
        ) from exc
    return asset


def persist_job_result(
    db: Session,
    job_id: str,
    worker_id: str,
    asset: Asset,
    result: dict,
    allowed_domains: list[str],
    now: datetime | None = None,
    max_records: int = 250,
) -> bool:
    current = _utc(now or datetime.now(UTC))
    job = db.scalar(select(AssessmentJob).where(AssessmentJob.id == job_id).with_for_update())
    if (
        job is None
        or job.worker_id != worker_id
        or job.lease_expires_at is None
        or _utc(job.lease_expires_at) <= current
        or job.asset_id != asset.id
        or job.target != asset.hostname
    ):
        return False
    if job.status == "cancel_requested":
        job.status = "cancelled"
        job.completed_at = current
        job.worker_id = None
        job.lease_expires_at = None
        job.heartbeat_at = None
        job.updated_at = current
        db.flush()
        db.add(
            record_audit_event(
                db,
                event_type="assessment.job.cancelled",
                subject=job.target,
                details=f"job_id={job.id}; asset_id={job.asset_id}; attempts={job.attempts}",
            )
        )
        return False
    if job.status != "running":
        return False

    locked_asset = db.scalar(select(Asset).where(Asset.id == job.asset_id).with_for_update())
    validate_job_asset(
        db,
        job,
        allowed_domains,
        now=current,
        asset_override=locked_asset,
    )
    assessment = add_assessment_result(
        db,
        result,
        locked_asset,
        max_records=max_records,
    )
    job.status = "succeeded"
    job.assessment_id = assessment.id
    job.completed_at = current
    job.worker_id = None
    job.lease_expires_at = None
    job.heartbeat_at = None
    job.updated_at = current
    job.last_error = None
    db.flush()
    db.add(
        record_audit_event(
            db,
            event_type="assessment.job.succeeded",
            subject=job.target,
            details=f"job_id={job.id}; assessment_id={assessment.id}; attempts={job.attempts}",
        )
    )
    return True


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


def _claim_job(worker_id: str, tenant_id: str = LEGACY_TENANT_ID) -> str | None:
    with SessionLocal() as db:
        set_tenant_context(db, tenant_id)
        item = claim_next_job(db, worker_id, lease_seconds=LEASE_SECONDS, tenant_id=tenant_id)
        if item is None:
            db.commit()
            return None
        job_id = item.id
        if item.status == "cancelled":
            _record_job_event(db, "assessment.job.cancelled", item)
            db.commit()
            return None
        if item.status == "dead_letter":
            _record_job_event(db, "assessment.job.dead_lettered", item)
            db.commit()
            return None
        _record_job_event(db, "assessment.job.claimed", item)
        db.commit()
        return job_id


def _finish_cancel(
    job_id: str,
    worker_id: str,
    tenant_id: str = LEGACY_TENANT_ID,
) -> None:
    with SessionLocal() as db:
        set_tenant_context(db, tenant_id)
        job = db.scalar(select(AssessmentJob).where(AssessmentJob.id == job_id))
        if job and finish_cancelled_job(db, job_id, worker_id):
            _record_job_event(db, "assessment.job.cancelled", job)
            db.commit()


def _fail_permanently(
    job_id: str,
    worker_id: str,
    summary: str,
    tenant_id: str = LEGACY_TENANT_ID,
) -> None:
    with SessionLocal() as db:
        set_tenant_context(db, tenant_id)
        item = fail_job_permanently(db, job_id, worker_id, summary)
        if item is not None:
            event_type = (
                "assessment.job.cancelled"
                if item.status == "cancelled"
                else "assessment.job.failed"
            )
            result = "denied" if item.status == "failed" else "success"
            _record_job_event(db, event_type, item, result=result)
            db.commit()


def _fail_retryably(
    job_id: str,
    worker_id: str,
    exception_type: str,
    tenant_id: str = LEGACY_TENANT_ID,
) -> None:
    # Store only a stable exception class and generic summary, never a raw trace,
    # URL, request header, secret or exception message.
    summary = f"{exception_type}: assessment execution failed"
    with SessionLocal() as db:
        set_tenant_context(db, tenant_id)
        item = fail_job_attempt(db, job_id, worker_id, summary)
        if item is not None:
            event_type = (
                "assessment.job.dead_lettered"
                if item.status == "dead_letter"
                else "assessment.job.retry_scheduled"
                if item.status == "queued"
                else "assessment.job.cancelled"
            )
            _record_job_event(db, event_type, item)
            db.commit()


async def _observe_worker_lease(
    job_id: str,
    worker_id: str,
    last_heartbeat: float,
    tenant_id: str = LEGACY_TENANT_ID,
) -> tuple[str, float]:
    with SessionLocal() as db:
        set_tenant_context(db, tenant_id)
        job = db.scalar(select(AssessmentJob).where(AssessmentJob.id == job_id))
        if job is None or job.worker_id != worker_id or job.lease_expires_at is None:
            return "lost", last_heartbeat
        now = datetime.now(UTC)
        if _utc(job.lease_expires_at) <= now:
            return "lost", last_heartbeat
        if job.status == "cancel_requested":
            if finish_cancelled_job(db, job_id, worker_id, now=now):
                _record_job_event(db, "assessment.job.cancelled", job)
                db.commit()
            return "cancelled", last_heartbeat
        if job.status != "running":
            return "lost", last_heartbeat
        monotonic_now = time.monotonic()
        if monotonic_now - last_heartbeat >= HEARTBEAT_SECONDS:
            if not heartbeat_job(db, job_id, worker_id, now=now, lease_seconds=LEASE_SECONDS):
                return "lost", last_heartbeat
            db.commit()
            return "running", monotonic_now
        return "running", last_heartbeat


async def _assess_with_lease(
    job_id: str,
    worker_id: str,
    target: str,
    context: dict,
    allowed_domains: list[str],
    timeout: float,
    tenant_id: str = LEGACY_TENANT_ID,
) -> dict | None:
    assessment_task = asyncio.create_task(
        assess_domain(
            target,
            allowed_domains,
            timeout=timeout,
            context=context,
        )
    )
    last_heartbeat = time.monotonic()
    try:
        while not assessment_task.done():
            await asyncio.wait({assessment_task}, timeout=1.0)
            if assessment_task.done():
                break
            state, last_heartbeat = await _observe_worker_lease(
                job_id,
                worker_id,
                last_heartbeat,
                tenant_id,
            )
            if state in ("cancelled", "lost"):
                assessment_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await assessment_task
                return None
        return await assessment_task
    except asyncio.CancelledError:
        assessment_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await assessment_task
        raise


def _persist_success(
    job_id: str,
    worker_id: str,
    asset: Asset,
    result: dict,
    tenant_id: str = LEGACY_TENANT_ID,
) -> bool:
    settings = get_settings()
    with SessionLocal() as db:
        set_tenant_context(db, tenant_id)
        saved = persist_job_result(
            db,
            job_id,
            worker_id,
            asset,
            result,
            allowed_domains=settings.allowed_domain_list,
            max_records=settings.max_assessment_records,
        )
        # A false result may still be a cooperative cancellation transition.
        # Committing is safe: no Assessment is added on any false path.
        db.commit()
        return saved


async def process_job(
    job_id: str,
    worker_id: str,
    tenant_id: str = LEGACY_TENANT_ID,
) -> None:
    settings = get_settings()
    with SessionLocal() as db:
        set_tenant_context(db, tenant_id)
        job = db.get(AssessmentJob, job_id)
        if job is None or job.worker_id != worker_id or job.status != "running":
            return
        try:
            asset = validate_job_asset(db, job, settings.allowed_domain_list)
        except PermanentJobError as exc:
            db.rollback()
            _fail_permanently(job_id, worker_id, str(exc), tenant_id)
            return
        target = job.target
        context = {
            "asset_criticality": asset.criticality,
            "asset_id": asset.id,
            "asset_environment": asset.environment,
        }
        db.commit()

    try:
        result = await _assess_with_lease(
            job_id,
            worker_id,
            target,
            context,
            settings.allowed_domain_list,
            settings.request_timeout_seconds,
            tenant_id,
        )
        if result is None:
            return
        try:
            saved = _persist_success(job_id, worker_id, asset, result, tenant_id)
        except PermanentJobError as exc:
            _fail_permanently(job_id, worker_id, str(exc), tenant_id)
            return
        if not saved:
            LOGGER.warning(
                "Worker discarded result after lease loss or state change: job_id=%s", job_id
            )
    except asyncio.CancelledError:
        raise
    except (PermanentJobError, ScopeViolation, ValueError) as exc:
        _fail_permanently(job_id, worker_id, type(exc).__name__, tenant_id)
    except Exception as exc:
        _fail_retryably(job_id, worker_id, type(exc).__name__, tenant_id)
        LOGGER.warning(
            "Assessment job attempt failed: job_id=%s; error_type=%s", job_id, type(exc).__name__
        )


WORKER_TICK_LOCK_KEY = 0x53454E54494E454C


def _rotated_tenant_ids(
    tenant_ids: list[str],
    *,
    minute_bucket: int | None = None,
) -> list[str]:
    """Rotate the first tenant by minute so one busy workspace cannot starve others."""
    if not tenant_ids:
        return []
    bucket = (
        int(datetime.now(UTC).timestamp() // 60)
        if minute_bucket is None
        else minute_bucket
    )
    offset = bucket % len(tenant_ids)
    return tenant_ids[offset:] + tenant_ids[:offset]


@contextlib.contextmanager
def _worker_tick_single_flight():
    """Hold a PostgreSQL session lock for the complete scheduled tick."""
    if engine.dialect.name != "postgresql":
        # Production configuration rejects SQLite; this keeps local tests usable.
        yield True
        return

    with engine.connect() as connection:
        acquired = bool(
            connection.execute(
                text("SELECT pg_try_advisory_lock(:lock_key)"),
                {"lock_key": WORKER_TICK_LOCK_KEY},
            ).scalar_one()
        )
        connection.commit()
        try:
            yield acquired
        finally:
            if acquired:
                try:
                    connection.execute(
                        text("SELECT pg_advisory_unlock(:lock_key)"),
                        {"lock_key": WORKER_TICK_LOCK_KEY},
                    ).scalar_one()
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise


async def process_one_job() -> str | None:
    """Claim and process one tenant-scoped job under the scheduled single-flight lock."""
    with _worker_tick_single_flight() as acquired:
        if not acquired:
            return None
        worker_id = uuid4().hex
        for tenant_id in _rotated_tenant_ids(_active_tenant_ids()):
            job_id = _claim_job(worker_id, tenant_id)
            if job_id is None:
                continue
            await process_job(job_id, worker_id, tenant_id)
            return job_id
        return None


async def run_worker() -> None:
    worker_id = uuid4().hex
    LOGGER.info("SENTINEL assessment worker started: worker_id=%s", worker_id)
    while True:
        processed = False
        for tenant_id in _rotated_tenant_ids(_active_tenant_ids()):
            job_id = _claim_job(worker_id, tenant_id)
            if job_id is None:
                continue
            processed = True
            await process_job(job_id, worker_id, tenant_id)
        if not processed:
            await asyncio.sleep(POLL_SECONDS)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    asyncio.run(run_worker())


if __name__ == "__main__":
    main()
