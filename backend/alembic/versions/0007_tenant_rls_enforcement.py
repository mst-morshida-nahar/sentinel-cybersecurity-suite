"""Force tenant isolation for SENTINEL operational tables.

Revision ID: 0007_tenant_rls_enforcement
Revises: 0006_auth_identity_uuids

RLS is fail-closed unless app.current_tenant is established transaction-locally.
The credential table is deliberately not RLS protected: API-key hash lookup is
the bootstrap operation used to discover the authenticated tenant.
"""

import sqlalchemy as sa
from alembic import op

revision = "0007_tenant_rls_enforcement"
down_revision = "0006_auth_identity_uuids"
branch_labels = None
depends_on = None

_OPERATIONAL_TABLES = (
    "assets",
    "assessments",
    "assessment_jobs",
    "remediation_tasks",
    "audit_events",
    "tenant_memberships",
    "company_profiles",
    "company_domain_challenges",
)


def _quote(identifier: str) -> str:
    return op.get_bind().dialect.identifier_preparer.quote(identifier)


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        # SQLite validates the revision chain; PostgreSQL owns RLS semantics.
        return

    schema = bind.execute(sa.text("SELECT current_schema()")).scalar_one()
    if not schema:
        raise RuntimeError("Cannot determine the schema for SENTINEL RLS migration.")

    quoted_schema = _quote(schema)
    for table in _OPERATIONAL_TABLES:
        if not sa.inspect(bind).has_table(table, schema=schema):
            raise RuntimeError(f"Required tenant table {schema}.{table} is missing.")

        quoted_table = _quote(table)
        relation = f"{quoted_schema}.{quoted_table}"

        policies = (
            bind.execute(
                sa.text(
                    """
                    SELECT policyname
                      FROM pg_policies
                     WHERE schemaname = :schema
                       AND tablename = :table
                    """
                ),
                {"schema": schema, "table": table},
            )
            .scalars()
            .all()
        )
        for policy_name in policies:
            op.execute(sa.text(f"DROP POLICY {_quote(policy_name)} ON {relation}"))

        op.execute(sa.text(f"ALTER TABLE {relation} ENABLE ROW LEVEL SECURITY"))
        op.execute(sa.text(f"ALTER TABLE {relation} FORCE ROW LEVEL SECURITY"))
        tenant_predicate = """tenant_id = NULLIF(
            current_setting('app.current_tenant', true),
            ''
        )"""
        op.execute(
            sa.text(
                f"""
                CREATE POLICY sentinel_tenant_access
                    ON {relation}
                    AS PERMISSIVE
                    FOR ALL
                    TO PUBLIC
                    USING ({tenant_predicate})
                    WITH CHECK ({tenant_predicate})
                """
            )
        )
        op.execute(
            sa.text(
                f"""
                CREATE POLICY sentinel_tenant_guard
                    ON {relation}
                    AS RESTRICTIVE
                    FOR ALL
                    TO PUBLIC
                    USING ({tenant_predicate})
                    WITH CHECK ({tenant_predicate})
                """
            )
        )

    # Credential hash lookup happens before a tenant can be resolved. Keep this
    # private backend-only table outside RLS, and remove any legacy broad policy.
    if sa.inspect(bind).has_table("api_credentials", schema=schema):
        relation = f"{quoted_schema}.{_quote('api_credentials')}"
        policies = (
            bind.execute(
                sa.text(
                    """
                    SELECT policyname
                      FROM pg_policies
                     WHERE schemaname = :schema
                       AND tablename = 'api_credentials'
                    """
                ),
                {"schema": schema},
            )
            .scalars()
            .all()
        )
        for policy_name in policies:
            op.execute(sa.text(f"DROP POLICY {_quote(policy_name)} ON {relation}"))
        op.execute(sa.text(f"ALTER TABLE {relation} NO FORCE ROW LEVEL SECURITY"))
        op.execute(sa.text(f"ALTER TABLE {relation} DISABLE ROW LEVEL SECURITY"))


def downgrade() -> None:
    # Deliberately retain FORCE RLS and restrictive policies on downgrade.
    # Removing tenant isolation would be an unsafe security regression.
    return
