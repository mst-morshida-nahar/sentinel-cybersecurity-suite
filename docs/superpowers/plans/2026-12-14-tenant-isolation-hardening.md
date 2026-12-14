# SENTINEL Tenant Isolation Hardening Implementation Plan

> **For agentic workers:** Use the host's task-by-task implementation workflow. Steps use checkbox syntax for tracking.

**Goal:** Enforce tenant boundaries consistently across API authentication, ORM operations, PostgreSQL RLS, audit events, and background assessment jobs.

**Architecture:** Carry the authenticated credential's tenant ID into one SQLAlchemy session context. Apply session-wide tenant criteria and write guards, restore a transaction-local PostgreSQL GUC on every transaction, and make the worker process each tenant using a separate scoped session. Back this with FORCE RLS and fail-closed policies on all operational tenant tables.

**Tech Stack:** Python 3.12/3.13, FastAPI, SQLAlchemy 2.x, Alembic, PostgreSQL 16/17, SQLite test fixtures, pytest, GitHub Actions.

**Spec:** docs/superpowers/specs/2026-12-14-tenant-isolation-hardening-design.md

## Global Constraints

- All changes stay in repository mst-morshida-nahar/sentinel-cybersecurity-suite on feat/sentinel-tenant-isolation-hardening.
- Do not call Cloudflare, Vercel, Supabase or other deployment/dashboard APIs.
- Never commit secret values.
- Preserve DNS pinning, authorization expiry, job leasing, cancellation, retry, and audit hash-chain behavior.
- Environment-configured static API credentials resolve only to LEGACY_TENANT_ID.
- Tenant identity must never be taken from query parameters, JSON bodies, path parameters, or unverified headers.
- PostgreSQL context uses transaction-local set_config('app.current_tenant', tenant_id, true).
- Keep api_credentials available for credential resolution before tenant context; tenant-scope its use after authentication.
- New migration preserves legacy rows and has a fail-closed downgrade.

## Review Focus

- Managed credential with missing or suspended tenant: authentication must fail closed.
- Session is committed and reused: tenant GUC must be restored for the next transaction.
- Caller requests another tenant's resource ID: return the same not-found response as a nonexistent resource.
- Explicit tenant ID on a new or modified ORM row conflicts with session tenant: reject before flush.
- Assessment worker crashes, retries, heartbeats, or cancels work: every database session must retain the trusted job tenant.

---

### Task 1: Tenant-aware authentication and SQLAlchemy session enforcement

**Files:**
- Modify: backend/app/auth.py
- Modify: backend/app/database.py
- Test: backend/tests/test_auth.py
- Create: backend/tests/test_tenant_isolation.py

**Interfaces:**
- ApiPrincipal(credential_id: str, role: str, credential_source: str, tenant_id: str)
- set_tenant_context(session: Session, tenant_id: str) -> None
- Session info key: tenant_id
- Tenant-scoped models: Asset, Assessment, AssessmentJob, RemediationTask, AuditEvent, ApiCredential

- [ ] Write tests for static-key legacy tenant binding, managed credential tenant binding, tenant-filtered reads, cross-tenant inserts/mutations rejected, and session tenant switching rejected.
- [ ] Run focused tests and confirm they fail because principal/session tenant scope is missing.
- [ ] Add tenant ID to the principal. Resolve managed credentials to their stored tenant; expunge the pre-auth credential ORM object before binding the tenant.
- [ ] Add SQLAlchemy session events: apply with_loader_criteria to tenant-scoped SELECT/UPDATE/DELETE operations; validate tenant IDs in before_flush; set the PostgreSQL GUC in after_begin.
- [ ] Implement immutable set_tenant_context, including immediate GUC application if called inside an already-active PostgreSQL transaction.
- [ ] Re-run focused tests and the full backend suite.
- [ ] Commit: feat(security): enforce tenant context in API sessions.

### Task 2: Tenant-bound audit and request security evidence

**Files:**
- Modify: backend/app/services/audit.py
- Modify: backend/app/main.py
- Test: backend/tests/test_audit_integrity.py
- Test: backend/tests/test_api_smoke.py

**Interfaces:**
- record_audit_event(..., tenant_id: str | None = None): explicit trusted tenant overrides session context; otherwise use session.info['tenant_id']; fall back to legacy only for unbound internal/test sessions.
- verify_audit_chain(db, tenant_id: str | None = None): resolves the same way.

- [ ] Add tests proving audit sequence allocation and verification are independent per tenant and default events use the authenticated session tenant.
- [ ] Run focused audit tests and observe expected failure.
- [ ] Make audit writes inherit session tenant; scope security-evidence persistence to the authenticated principal when available, and send unauthenticated probes to the legacy security journal.
- [ ] Run audit and API smoke tests, including export and security-event routes.
- [ ] Commit: fix(security): scope audit evidence to authenticated tenant.

### Task 3: Tenant-isolated assessment queue worker

**Files:**
- Modify: backend/app/worker.py
- Modify: backend/app/services/jobs.py only if a tenant argument is needed by a queue boundary
- Test: backend/tests/test_worker.py
- Test: backend/tests/test_postgres_job_queue.py

**Interfaces:**
- _active_tenant_ids() -> list[str]: reads active IDs from the trusted tenant registry.
- _claim_job(worker_id: str, tenant_id: str) -> str | None
- process_job(job_id: str, worker_id: str, tenant_id: str) -> None
- Every helper opening a new session receives the same trusted tenant_id.

- [ ] Add tests proving jobs from another tenant are not claimable, per-tenant claim isolation, and tenant context is applied to heartbeat/failure/completion sessions.
- [ ] Run focused worker tests and observe expected failure.
- [ ] Enumerate active tenants from the registry, use a separate tenant-bound session for every claim and processing helper, and apply a deterministic minute-based round-robin start for the one-job scheduled tick.
- [ ] Preserve one-job-per-scheduled-tick, lease validation, retry/backoff, cooperative cancellation, and atomic assessment/audit persistence.
- [ ] Run all worker and queue tests.
- [ ] Commit: fix(worker): isolate assessment processing by tenant.

### Task 4: FORCE RLS migrations for operational data

**Files:**
- Create: backend/alembic/versions/0007_tenant_rls_enforcement.py
- Create: deploy/supabase/migrations/20261214_tenant_rls_enforcement.sql
- Modify: backend/tests/test_migrations.py
- Test: PostgreSQL migration CI job in .github/workflows/ci.yml

**Interfaces:**
- RLS tables: assets, assessments, assessment_jobs, remediation_tasks, audit_events.
- Policy: sentinel_tenant_isolation; USING and WITH CHECK compare tenant_id to NULLIF(current_setting('app.current_tenant', true), '').

- [ ] Add migration tests for new revision and downgrade/upgrade cycle.
- [ ] Run migration tests and observe expected revision/policy failures.
- [ ] Add PostgreSQL-only Alembic migration that enables and forces RLS, removes old unrestricted/duplicate named policies, and creates a fail-closed policy for every operational tenant table.
- [ ] Add matching Supabase SQL migration against schema sentinel; do not execute it against live project.
- [ ] Run full migration tests and PostgreSQL migration CI.
- [ ] Commit: feat(db): force tenant RLS on operational tables.

### Task 5: Security documentation and branch CI

**Files:**
- Modify: docs/access-control.md
- Modify: docs/assessment-jobs.md
- Modify: docs/architecture.md
- Modify: .github/workflows/ci.yml
- Modify: README.md

**Interfaces:**
- Document service-key tenancy, GUC lifecycle, RLS table list, worker tenant scheduling and api_credentials bootstrap exception.
- Pushes to feat/sentinel-* run existing CI; deploy workflow remains main-only.

- [ ] Add docs for tenant security invariants and operational limitations.
- [ ] Add feat/sentinel-* to CI push branch filter; do not add deployment behavior for feature branches.
- [ ] Verify workflow YAML, Gitleaks, CodeQL, Python tests, Ruff and PostgreSQL migration checks.
- [ ] Commit: docs(security): document tenant isolation enforcement.

## Final Review

Review all changed paths for tenant-context bypasses, unscoped resource reads, direct SQL updates, session identity-map exposure, worker session omissions, and permissive RLS policies. Do not merge to main or deploy. Leave the feature branch ready for review.
