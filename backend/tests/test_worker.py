import importlib
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.models import Assessment, AssessmentJob, Asset, AuditEvent, Tenant
from app.services.jobs import claim_next_job, enqueue_assessment_job


def make_asset(
    db, hostname="worker.example.com", status="active", expires_in_days=30, tenant_id=None
):
    asset = Asset(
        tenant_id=tenant_id,
        hostname=hostname,
        name="Worker test asset",
        owner="Platform Security",
        environment="production",
        criticality=1.2,
        authorization_expires_at=datetime.now(UTC) + timedelta(days=expires_in_days),
        authorization_reference="CHANGE-WORKER-001",
        status=status,
        tags=["worker-test"],
    )
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


def result_for(hostname):
    return {
        "target": hostname,
        "status": "completed",
        "score": 25,
        "risk_level": "low",
        "findings": [],
        "evidence": {"web": {}, "tls": {}, "dns": {}},
        "risk_explanation": {"model": "sentinel-exponential-v2", "drivers": []},
    }


def worker_module():
    return importlib.import_module("app.worker")


TENANT_A = "00000000-0000-4000-8000-000000000201"
TENANT_B = "00000000-0000-4000-8000-000000000202"


def test_worker_claims_only_jobs_from_the_selected_tenant(tmp_path, monkeypatch):
    worker = worker_module()
    isolated_engine = create_engine(f"sqlite:///{tmp_path / 'worker-tenant-claims.sqlite'}")
    Base.metadata.create_all(isolated_engine)
    Session = sessionmaker(bind=isolated_engine, expire_on_commit=False)
    monkeypatch.setattr(worker, "SessionLocal", Session)

    with Session() as db:
        db.add_all(
            [
                Tenant(
                    id=TENANT_A,
                    slug="worker-tenant-a",
                    name="Worker Tenant A",
                    workspace_type="personal",
                ),
                Tenant(
                    id=TENANT_B,
                    slug="worker-tenant-b",
                    name="Worker Tenant B",
                    workspace_type="company",
                ),
            ]
        )
        db.commit()
        asset_a = make_asset(db, "a.worker.example.com", tenant_id=TENANT_A)
        asset_b = make_asset(db, "b.worker.example.com", tenant_id=TENANT_B)
        scheduled_for = datetime.now(UTC) - timedelta(seconds=5)
        job_a = enqueue_assessment_job(db, asset_a, scheduled_for=scheduled_for)
        job_b = enqueue_assessment_job(db, asset_b, scheduled_for=scheduled_for)
        db.commit()
        assert job_a.tenant_id == TENANT_A
        assert job_b.tenant_id == TENANT_B
        job_a_id = job_a.id
        job_b_id = job_b.id

    assert worker._claim_job("worker-a", TENANT_A) == job_a_id

    with Session() as db:
        db.info["tenant_id"] = TENANT_B
        other_job = db.get(AssessmentJob, job_b_id)
        assert other_job is not None
        assert other_job.status == "queued"

    assert worker._claim_job("worker-b", TENANT_B) == job_b_id
    isolated_engine.dispose()


def test_worker_lists_only_active_tenants_in_stable_order(tmp_path, monkeypatch):
    worker = worker_module()
    isolated_engine = create_engine(f"sqlite:///{tmp_path / 'worker-active-tenants.sqlite'}")
    Base.metadata.create_all(isolated_engine)
    Session = sessionmaker(bind=isolated_engine, expire_on_commit=False)
    monkeypatch.setattr(worker, "SessionLocal", Session)

    with Session() as db:
        db.add_all(
            [
                Tenant(
                    id=TENANT_B,
                    slug="active-b",
                    name="Active B",
                    workspace_type="company",
                    status="active",
                ),
                Tenant(
                    id=TENANT_A,
                    slug="active-a",
                    name="Active A",
                    workspace_type="personal",
                    status="active",
                ),
                Tenant(
                    id="00000000-0000-4000-8000-000000000203",
                    slug="suspended",
                    name="Suspended",
                    workspace_type="company",
                    status="suspended",
                ),
            ]
        )
        db.commit()

    assert worker._active_tenant_ids() == [TENANT_A, TENANT_B]
    isolated_engine.dispose()


def test_worker_tenant_rotation_is_deterministic():
    worker = worker_module()
    tenant_ids = [TENANT_A, TENANT_B, "00000000-0000-4000-8000-000000000203"]

    assert worker._rotated_tenant_ids(tenant_ids, minute_bucket=0) == tenant_ids
    assert worker._rotated_tenant_ids(tenant_ids, minute_bucket=1) == [
        TENANT_B,
        "00000000-0000-4000-8000-000000000203",
        TENANT_A,
    ]


def test_worker_refuses_paused_asset_and_expired_authorization(tmp_path):
    worker = worker_module()
    engine = create_engine(f"sqlite:///{tmp_path / 'worker-authorization.sqlite'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    with Session() as db:
        paused = make_asset(db, "paused-worker.example.com", status="paused")
        paused_job = enqueue_assessment_job(db, paused)
        with pytest.raises(worker.PermanentJobError):
            worker.validate_job_asset(db, paused_job, ["example.com"])

        expired = make_asset(db, "expired-worker.example.com", expires_in_days=30)
        expired.authorization_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        db.commit()
        expired_job = enqueue_assessment_job(db, expired)
        with pytest.raises(worker.PermanentJobError):
            worker.validate_job_asset(db, expired_job, ["example.com"])
    engine.dispose()


def test_worker_refuses_target_snapshot_or_allowlist_mismatch(tmp_path):
    worker = worker_module()
    engine = create_engine(f"sqlite:///{tmp_path / 'worker-snapshot.sqlite'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    with Session() as db:
        asset = make_asset(db)
        job = enqueue_assessment_job(db, asset)
        job.target = "different.example.com"
        db.commit()
        with pytest.raises(worker.PermanentJobError):
            worker.validate_job_asset(db, job, ["example.com"])

        job.target = asset.hostname
        db.commit()
        with pytest.raises(worker.PermanentJobError):
            worker.validate_job_asset(db, job, ["other.example.net"])
    engine.dispose()


def test_worker_persists_assessment_and_job_success_in_one_transaction(tmp_path):
    worker = worker_module()
    engine = create_engine(f"sqlite:///{tmp_path / 'worker-success.sqlite'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime(2026, 11, 6, 0, 0, tzinfo=UTC)
    with Session() as db:
        asset = make_asset(db)
        job = enqueue_assessment_job(db, asset, scheduled_for=now)
        claimed = claim_next_job(db, "worker-a", now=now)
        assert claimed.id == job.id

        persisted = worker.persist_job_result(
            db,
            job_id=job.id,
            worker_id="worker-a",
            asset=asset,
            result=result_for(asset.hostname),
            allowed_domains=["example.com"],
            now=now,
        )
        assert persisted is True
        db.commit()

        db.refresh(job)
        assessment = db.get(Assessment, job.assessment_id)
        assert job.status == "succeeded"
        assert assessment.target == asset.hostname
        assert assessment.asset_id == asset.id
        assert db.scalar(select(func.count()).select_from(Assessment)) == 1
    engine.dispose()


def test_worker_discards_result_after_lease_is_lost(tmp_path):
    worker = worker_module()
    engine = create_engine(f"sqlite:///{tmp_path / 'worker-lease.sqlite'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime(2026, 11, 6, 0, 0, tzinfo=UTC)
    with Session() as db:
        asset = make_asset(db)
        job = enqueue_assessment_job(db, asset, scheduled_for=now)
        claim_next_job(db, "worker-a", now=now)

        persisted = worker.persist_job_result(
            db,
            job_id=job.id,
            worker_id="worker-a",
            asset=asset,
            result=result_for(asset.hostname),
            allowed_domains=["example.com"],
            now=now + timedelta(seconds=61),
        )
        assert persisted is False
        assert db.scalar(select(func.count()).select_from(Assessment)) == 0
        db.refresh(job)
        assert job.status == "running"
    engine.dispose()


def test_worker_rechecks_authorization_before_persisting_result(tmp_path):
    worker = worker_module()
    engine = create_engine(f"sqlite:///{tmp_path / 'worker-expiry-on-completion.sqlite'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime(2026, 11, 6, 0, 0, tzinfo=UTC)
    with Session() as db:
        asset = make_asset(db)
        job = enqueue_assessment_job(db, asset, scheduled_for=now)
        claim_next_job(db, "worker-a", now=now)
        asset.authorization_expires_at = now - timedelta(seconds=1)
        db.flush()

        with pytest.raises(worker.PermanentJobError):
            worker.persist_job_result(
                db,
                job_id=job.id,
                worker_id="worker-a",
                asset=asset,
                result=result_for(asset.hostname),
                allowed_domains=["example.com"],
                now=now,
            )
        assert db.scalar(select(func.count()).select_from(Assessment)) == 0
    engine.dispose()


def test_worker_audits_dead_letter_after_expired_worker_lease(tmp_path, monkeypatch):
    worker = worker_module()
    engine = create_engine(f"sqlite:///{tmp_path / 'worker-expired-dead-letter.sqlite'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(worker, "SessionLocal", Session)
    now = datetime.now(UTC)

    with Session() as db:
        asset = make_asset(db, "dead-letter-recovery.example.com")
        job = enqueue_assessment_job(db, asset, scheduled_for=now - timedelta(minutes=1))
        job.status = "running"
        job.attempts = 3
        job.max_attempts = 3
        job.worker_id = "worker-that-crashed"
        job.lease_expires_at = now - timedelta(seconds=1)
        db.commit()
        job_id = job.id

    assert worker._claim_job("replacement-worker") is None

    with Session() as db:
        persisted = db.get(AssessmentJob, job_id)
        events = db.scalars(
            select(AuditEvent).where(AuditEvent.event_type == "assessment.job.dead_lettered")
        ).all()
        assert persisted.status == "dead_letter"
        assert persisted.worker_id is None
        assert len(events) == 1
        assert f"job_id={job_id}" in events[0].details
    engine.dispose()


def test_worker_audits_cancelled_job_after_expired_worker_lease(tmp_path, monkeypatch):
    worker = worker_module()
    engine = create_engine(f"sqlite:///{tmp_path / 'worker-expired-cancelled.sqlite'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(worker, "SessionLocal", Session)
    now = datetime.now(UTC)

    with Session() as db:
        asset = make_asset(db, "cancel-recovery.example.com")
        job = enqueue_assessment_job(db, asset, scheduled_for=now - timedelta(minutes=1))
        job.status = "cancel_requested"
        job.attempts = 1
        job.worker_id = "worker-that-crashed"
        job.lease_expires_at = now - timedelta(seconds=1)
        job.cancel_requested_at = now - timedelta(seconds=30)
        db.commit()
        job_id = job.id

    assert worker._claim_job("replacement-worker") is None

    with Session() as db:
        persisted = db.get(AssessmentJob, job_id)
        events = db.scalars(
            select(AuditEvent).where(AuditEvent.event_type == "assessment.job.cancelled")
        ).all()
        assert persisted.status == "cancelled"
        assert persisted.worker_id is None
        assert len(events) == 1
        assert f"job_id={job_id}" in events[0].details
    engine.dispose()
