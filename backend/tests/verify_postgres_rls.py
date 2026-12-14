"""PostgreSQL integration check for SENTINEL tenant RLS.

Run after Alembic upgrade in the disposable GitHub Actions PostgreSQL service.
The test creates an isolated NOLOGIN/NOBYPASSRLS role and temporary tenant rows.
"""

from __future__ import annotations

from uuid import uuid4

from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.database import set_tenant_context
from app.models import Asset

from app.config import get_settings

OPERATIONAL_TABLES = (
    "assets",
    "assessments",
    "assessment_jobs",
    "remediation_tasks",
    "audit_events",
    "tenant_memberships",
    "company_profiles",
    "company_domain_challenges",
)
PROBE_ROLE = "sentinel_rls_ci_probe"


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def main() -> None:
    engine = create_engine(get_settings().database_url, pool_pre_ping=True)
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    asset_a = str(uuid4())
    asset_b = str(uuid4())
    forged_asset = str(uuid4())

    try:
        with engine.connect() as connection:
            schema = connection.execute(text("SELECT current_schema()")).scalar_one()
            _check(bool(schema), "PostgreSQL did not resolve current_schema().")

            for table in OPERATIONAL_TABLES:
                state = connection.execute(
                    text(
                        """
                        SELECT c.relrowsecurity, c.relforcerowsecurity
                          FROM pg_class c
                          JOIN pg_namespace n ON n.oid = c.relnamespace
                         WHERE n.nspname = :schema
                           AND c.relname = :table
                        """
                    ),
                    {"schema": schema, "table": table},
                ).one_or_none()
                _check(state is not None, f"Missing tenant table {schema}.{table}.")
                _check(state[0] and state[1], f"RLS is not enabled and forced on {table}.")

                policies = connection.execute(
                    text(
                        """
                        SELECT policyname, permissive, qual, with_check
                          FROM pg_policies
                         WHERE schemaname = :schema
                           AND tablename = :table
                        """
                    ),
                    {"schema": schema, "table": table},
                ).all()
                _check(
                    len(policies) == 2
                    and {policy[0] for policy in policies}
                    == {"sentinel_tenant_access", "sentinel_tenant_guard"}
                    and {policy[1] for policy in policies} == {"PERMISSIVE", "RESTRICTIVE"},
                    f"{table} has missing tenant access/guard policies: {policies!r}",
                )
                _check(
                    all(
                        "app.current_tenant" in (policy[2] or "")
                        and "app.current_tenant" in (policy[3] or "")
                        for policy in policies
                    ),
                    f"{table} policy is missing tenant context checks.",
                )

            credentials_rls = connection.execute(
                text(
                    """
                    SELECT c.relrowsecurity, c.relforcerowsecurity
                      FROM pg_class c
                      JOIN pg_namespace n ON n.oid = c.relnamespace
                     WHERE n.nspname = :schema
                       AND c.relname = 'api_credentials'
                    """
                ),
                {"schema": schema},
            ).one()
            _check(
                not credentials_rls[0] and not credentials_rls[1],
                "api_credentials must remain outside RLS for the pre-tenant credential lookup path.",
            )

        # Test data is seeded by the disposable CI database owner before
        # switching to a role that cannot bypass row-level security.
        with engine.begin() as connection:
            connection.execute(
                text(
                    """
                    INSERT INTO tenants
                        (id, slug, name, workspace_type, status, created_at, updated_at)
                    VALUES
                        (:a, :slug_a, 'RLS tenant A', 'personal', 'active', now(), now()),
                        (:b, :slug_b, 'RLS tenant B', 'company', 'active', now(), now())
                    """
                ),
                {
                    "a": tenant_a,
                    "b": tenant_b,
                    "slug_a": f"rls-a-{tenant_a[:8]}",
                    "slug_b": f"rls-b-{tenant_b[:8]}",
                },
            )
            for asset_id, tenant_id, hostname in (
                (asset_a, tenant_a, "rls-a.example.com"),
                (asset_b, tenant_b, "rls-b.example.com"),
            ):
                connection.execute(
                    text(
                        """
                        INSERT INTO assets
                            (id, tenant_id, hostname, name, owner, environment,
                             criticality, authorization_expires_at,
                             authorization_reference, status, tags, created_at, updated_at)
                        VALUES
                            (:id, :tenant_id, :hostname, :hostname, 'RLS CI',
                             'test', 1.0, now() + interval '1 day',
                             'CI-RLS-TEST', 'active', '[]'::json, now(), now())
                        """
                    ),
                    {"id": asset_id, "tenant_id": tenant_id, "hostname": hostname},
                )

        # Prove the application session hook binds tenant context for every
        # PostgreSQL transaction, including one opened after commit on a pooled
        # connection. These ORM operations are also explicitly tenant-filtered.
        with Session(engine) as db:
            set_tenant_context(db, tenant_a)
            current_tenant = db.scalar(text("SELECT current_setting('app.current_tenant', true)"))
            _check(current_tenant == tenant_a, "First transaction lacks tenant context.")

            visible_assets = db.scalars(select(Asset).where(Asset.id.in_([asset_a, asset_b]))).all()
            _check(
                [asset.id for asset in visible_assets] == [asset_a],
                "SQLAlchemy ORM criteria exposed another tenant's asset.",
            )
            db.commit()

            # PostgreSQL resets transaction-local settings at commit. The
            # Session after_begin hook must restore it on the next transaction.
            current_tenant = db.scalar(text("SELECT current_setting('app.current_tenant', true)"))
            _check(
                current_tenant == tenant_a,
                "Tenant context was not restored after a transaction boundary.",
            )
            db.rollback()

        # Create a restricted probe role. FORCE RLS applies to table owners,
        # and SET ROLE ensures the test never relies on the CI superuser bypass.
        with engine.begin() as connection:
            role_exists = connection.execute(
                text("SELECT 1 FROM pg_roles WHERE rolname = :role"),
                {"role": PROBE_ROLE},
            ).scalar_one_or_none()
            if role_exists:
                connection.execute(text(f'DROP OWNED BY "{PROBE_ROLE}"'))
                connection.execute(text(f'DROP ROLE "{PROBE_ROLE}"'))
            connection.execute(
                text(
                    f'CREATE ROLE "{PROBE_ROLE}" NOLOGIN NOSUPERUSER NOCREATEDB '
                    "NOCREATEROLE NOINHERIT NOBYPASSRLS"
                )
            )
            connection.execute(text(f'GRANT USAGE ON SCHEMA "{schema}" TO "{PROBE_ROLE}"'))
            connection.execute(
                text(
                    f'GRANT SELECT, INSERT, UPDATE, DELETE ON "{schema}"."assets" TO "{PROBE_ROLE}"'
                )
            )

        with engine.connect() as connection:
            transaction = connection.begin()
            try:
                connection.execute(text(f'SET LOCAL ROLE "{PROBE_ROLE}"'))
                role_state = connection.execute(
                    text(
                        """
                        SELECT rolsuper, rolbypassrls
                          FROM pg_roles
                         WHERE rolname = current_user
                        """
                    )
                ).one()
                _check(not role_state[0] and not role_state[1], "RLS probe role can bypass RLS.")

                connection.execute(
                    text("SELECT set_config('app.current_tenant', :tenant, true)"),
                    {"tenant": tenant_a},
                )
                visible = connection.execute(
                    text("SELECT id, tenant_id FROM assets WHERE id IN (:a, :b) ORDER BY id"),
                    {"a": asset_a, "b": asset_b},
                ).all()
                _check(
                    len(visible) == 1 and visible[0][0] == asset_a and visible[0][1] == tenant_a,
                    "Tenant A can see another tenant's asset or cannot see its own asset.",
                )

                updated = connection.execute(
                    text("UPDATE assets SET name = 'cross-tenant-update' WHERE id = :id"),
                    {"id": asset_b},
                )
                _check(updated.rowcount == 0, "Tenant A updated Tenant B's asset.")

                savepoint = connection.begin_nested()
                try:
                    connection.execute(
                        text(
                            """
                            INSERT INTO assets
                                (id, tenant_id, hostname, name, owner, environment,
                                 criticality, authorization_expires_at,
                                 authorization_reference, status, tags, created_at, updated_at)
                            VALUES
                                (:id, :tenant_id, 'forged.example.com', 'forged', 'RLS CI',
                                 'test', 1.0, now() + interval '1 day',
                                 'CI-RLS-TEST', 'active', '[]'::json, now(), now())
                            """
                        ),
                        {"id": forged_asset, "tenant_id": tenant_b},
                    )
                except DBAPIError:
                    savepoint.rollback()
                else:
                    savepoint.rollback()
                    raise AssertionError("Tenant A inserted a row for Tenant B.")

                connection.execute(text("SELECT set_config('app.current_tenant', '', true)"))
                no_context = connection.execute(
                    text("SELECT count(*) FROM assets WHERE id IN (:a, :b)"),
                    {"a": asset_a, "b": asset_b},
                ).scalar_one()
                _check(no_context == 0, "Rows are visible without transaction tenant context.")

                connection.execute(
                    text("SELECT set_config('app.current_tenant', :tenant, true)"),
                    {"tenant": tenant_b},
                )
                visible_b = (
                    connection.execute(
                        text("SELECT id FROM assets WHERE id IN (:a, :b)"),
                        {"a": asset_a, "b": asset_b},
                    )
                    .scalars()
                    .all()
                )
                _check(visible_b == [asset_b], "Tenant B cannot see only its own asset.")
            finally:
                transaction.rollback()

        with engine.begin() as connection:
            connection.execute(text(f'DROP OWNED BY "{PROBE_ROLE}"'))
            connection.execute(text(f'DROP ROLE "{PROBE_ROLE}"'))
            connection.execute(
                text("DELETE FROM assets WHERE id IN (:a, :b, :forged)"),
                {"a": asset_a, "b": asset_b, "forged": forged_asset},
            )
            connection.execute(
                text("DELETE FROM tenants WHERE id IN (:a, :b)"),
                {"a": tenant_a, "b": tenant_b},
            )
        print(
            "PostgreSQL RLS verification passed: forced policies on all tenant data, tenant reads, updates, inserts and missing-context denial."
        )
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
