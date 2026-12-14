from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app import database
from app.models import Asset, Tenant

TENANT_A = "00000000-0000-4000-8000-000000000101"
TENANT_B = "00000000-0000-4000-8000-000000000102"


def _asset(hostname: str, tenant_id: str) -> Asset:
    now = datetime.now(UTC)
    return Asset(
        tenant_id=tenant_id,
        hostname=hostname,
        name=hostname,
        owner="Security",
        environment="production",
        criticality=1.0,
        authorization_expires_at=now + timedelta(days=30),
        authorization_reference="TEST-APPROVAL",
        status="active",
        tags=[],
        created_at=now,
        updated_at=now,
    )


@pytest.fixture
def tenant_database():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    database.Base.metadata.create_all(engine)
    with Session(engine) as db:
        db.add_all(
            [
                Tenant(id=TENANT_A, slug="tenant-a", name="Tenant A", workspace_type="personal"),
                Tenant(id=TENANT_B, slug="tenant-b", name="Tenant B", workspace_type="company"),
                _asset("a.example.com", TENANT_A),
                _asset("b.example.com", TENANT_B),
            ]
        )
        db.commit()
    try:
        yield engine
    finally:
        engine.dispose()


def test_tenant_session_filters_select_and_get_by_tenant(tenant_database):
    with Session(tenant_database) as db:
        db.info["tenant_id"] = TENANT_A

        assets = db.scalars(select(Asset).order_by(Asset.hostname)).all()

        assert [asset.hostname for asset in assets] == ["a.example.com"]
        assert db.scalar(select(Asset).where(Asset.hostname == "b.example.com")) is None


def test_tenant_session_rejects_insert_for_another_tenant(tenant_database):
    with Session(tenant_database) as db:
        db.info["tenant_id"] = TENANT_A
        db.add(_asset("forged.example.com", TENANT_B))

        with pytest.raises(ValueError, match="does not match the session tenant"):
            db.flush()


def test_tenant_session_rejects_mutating_foreign_identity_map_object(tenant_database):
    with Session(tenant_database) as db:
        foreign_asset = db.scalar(select(Asset).where(Asset.tenant_id == TENANT_B))
        assert foreign_asset is not None

        db.info["tenant_id"] = TENANT_A
        foreign_asset.name = "cross-tenant-tamper"

        with pytest.raises(ValueError, match="does not match the session tenant"):
            db.flush()


def test_raw_parameterized_sql_remains_usable_in_tenant_session(tenant_database):
    with Session(tenant_database) as db:
        db.info["tenant_id"] = TENANT_A

        result = db.execute(text("SELECT :value AS value"), {"value": 7})

        assert result.scalar_one() == 7


def test_session_cannot_switch_tenant_context(tenant_database):
    with Session(tenant_database) as db:
        set_tenant_context = getattr(database, "set_tenant_context", None)
        assert callable(set_tenant_context), "database session tenant context helper is missing"
        set_tenant_context(db, TENANT_A)
        with pytest.raises(ValueError, match="already bound to another tenant"):
            set_tenant_context(db, TENANT_B)
