from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker, with_loader_criteria

from app.config import get_settings


class Base(DeclarativeBase):
    pass


class TenantContextError(ValueError):
    """Raised when a database session violates its immutable tenant binding."""


def _tenant_scoped_models():
    # Import lazily because models import Base from this module.
    from app.models import (
        ApiCredential,
        Assessment,
        AssessmentJob,
        Asset,
        AuditEvent,
        CompanyDomainChallenge,
        CompanyProfile,
        RemediationTask,
        TenantMembership,
    )

    return (
        ApiCredential,
        Assessment,
        AssessmentJob,
        Asset,
        AuditEvent,
        CompanyDomainChallenge,
        CompanyProfile,
        RemediationTask,
        TenantMembership,
    )


def set_tenant_context(session: Session, tenant_id: str) -> None:
    """Bind a SQLAlchemy session to one authenticated tenant.

    A session is never allowed to change tenant identity. Objects loaded before
    authentication are checked so the identity map cannot bypass SQL filters.
    """
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise TenantContextError("A non-empty tenant ID is required.")

    normalized = tenant_id.strip()
    current = session.info.get("tenant_id")
    if current is not None and current != normalized:
        raise TenantContextError("Database session is already bound to another tenant.")

    scoped_models = _tenant_scoped_models()
    for instance in tuple(session.identity_map.values()):
        if isinstance(instance, scoped_models):
            if getattr(instance, "tenant_id", None) != normalized:
                raise TenantContextError(
                    "Database session contains objects from another tenant; "
                    "discard the session before binding a tenant."
                )

    session.info["tenant_id"] = normalized

    # If authentication starts after a query in this transaction, establish
    # the PostgreSQL GUC immediately. Future transactions use after_begin.
    bind = session.get_bind()
    if session.in_transaction() and bind.dialect.name == "postgresql":
        session.connection().execute(
            text("SELECT set_config('app.current_tenant', :tenant_id, true)"),
            {"tenant_id": normalized},
        )


@event.listens_for(Session, "do_orm_execute")
def _apply_tenant_query_criteria(execute_state) -> None:
    tenant_id = execute_state.session.info.get("tenant_id")
    if not tenant_id or not execute_state.is_orm_statement:
        return
    if not (execute_state.is_select or execute_state.is_update or execute_state.is_delete):
        return

    statement = execute_state.statement
    for model in _tenant_scoped_models():
        statement = statement.options(
            with_loader_criteria(
                model,
                lambda entity: entity.tenant_id == tenant_id,
                include_aliases=True,
            )
        )
    execute_state.statement = statement


@event.listens_for(Session, "before_flush")
def _enforce_tenant_writes(session: Session, _flush_context, _instances) -> None:
    tenant_id = session.info.get("tenant_id")
    if not tenant_id:
        return

    scoped_models = _tenant_scoped_models()
    for instance in tuple(session.new) + tuple(session.dirty) + tuple(session.deleted):
        if not isinstance(instance, scoped_models):
            continue

        row_tenant_id = getattr(instance, "tenant_id", None)
        if instance in session.new and row_tenant_id is None:
            instance.tenant_id = tenant_id
            continue
        if row_tenant_id != tenant_id:
            raise TenantContextError(
                "Tenant-owned row tenant_id does not match the session tenant."
            )


@event.listens_for(Session, "after_begin")
def _set_transaction_local_tenant(session: Session, _transaction, connection) -> None:
    tenant_id = session.info.get("tenant_id")
    if tenant_id and connection.dialect.name == "postgresql":
        connection.execute(
            text("SELECT set_config('app.current_tenant', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )


def build_engine():
    url = get_settings().database_url
    kwargs = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    else:
        kwargs.update(
            pool_size=5,
            max_overflow=10,
            pool_timeout=30,
            pool_recycle=1800,
        )
    return create_engine(url, **kwargs)


engine = build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
