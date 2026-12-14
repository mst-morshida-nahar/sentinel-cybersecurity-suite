# SENTINEL Tenant Isolation Hardening Design

**Date:** 2026-12-14  
**Branch:** feat/sentinel-tenant-isolation-hardening

## Intent

Enforce tenant boundaries consistently in SENTINEL's service-credential API, SQLAlchemy ORM operations, PostgreSQL transactions, background assessment processing, and database row-level security. A workspace must not read, modify, export, or process another workspace's security data, even when a caller supplies another tenant's resource identifier.

## Current findings

- ApiCredential already stores tenant_id, but ApiPrincipal carries only credential ID, role, and source.
- Managed-key lookup occurs before tenant context exists; this lookup must remain possible to authenticate the bearer token.
- SQLAlchemy sessions do not set app.current_tenant, while current Supabase RLS policies require it.
- API and worker ORM queries are not globally tenant-scoped.
- The assessment worker claims from the shared job table and must process each tenant under its own context.
- The Alembic chain ends at 0006_auth_identity_uuids; Supabase-managed migrations are tracked separately.

## Goals

1. Resolve each authenticated service credential to exactly one tenant.
2. Bind that tenant to the request's SQLAlchemy session and prevent tenant switching within a session.
3. Apply tenant filtering to ORM SELECT, UPDATE and DELETE operations and validate tenant-owned entities before flush.
4. Reapply transaction-local app.current_tenant after every PostgreSQL transaction begins.
5. Make audit entries inherit the active tenant unless trusted internal code supplies an explicit tenant.
6. Process queued jobs under the tenant resolved from the trusted registry.
7. Enable and FORCE RLS on assets, assessments, assessment_jobs, remediation_tasks, audit_events, tenant_memberships, company_profiles and company_domain_challenges, removing old permissive policies.
8. Preserve existing legacy rows by mapping environment-configured static keys to LEGACY_TENANT_ID.

## Non-goals

- No Cloudflare, Vercel, Supabase dashboard, DNS, deployment, or secret changes.
- No new user signup, OIDC/SAML, MFA, billing, or UI redesign.
- No arbitrary-target scanning or changes to authorized-scope rules.
- No RLS on api_credentials in this phase: key-hash lookup is the bootstrap step used to discover tenant identity. The table remains private to the backend database role and is tenant-filtered after authentication. A definer-mediated lookup can be a separate security enhancement.

## Approaches considered

1. Route-by-route tenant filters: minimal changes, but easy to miss new endpoints and background queries.
2. SQLAlchemy session-wide tenant enforcement plus PostgreSQL RLS (recommended): one trusted request context applies to ORM operations, while RLS protects the database boundary. It preserves the existing FastAPI/SQLAlchemy assessment engine.
3. Immediate full Worker-native backend rewrite: moves too much runtime code at once and creates parity risk for DNS pinning, queue leases and current security controls.

## Chosen design

Use approach 2. ApiPrincipal gains tenant_id. Environment keys map to the legacy tenant; managed keys use the tenant_id stored with the credential. The authenticated tenant is bound to the same request session used by endpoint dependencies. Tenant-owned ORM models are filtered by SQLAlchemy session events; inserts and mutations carrying a different tenant ID are rejected. A PostgreSQL after_begin hook sets app.current_tenant transaction-locally so pooled connections cannot retain a previous tenant's context.

The worker reads active tenant IDs from the trusted registry, opens a distinct session per tenant, claims only that tenant's jobs, and carries the tenant ID into heartbeat, cancellation, failure and persistence operations. Tenant IDs never come from job payloads or public requests.

An additive Alembic migration and matching Supabase SQL migration replace old broad policies with one fail-closed policy on five operational tables. RLS is enabled and forced. The policy compares tenant_id with NULLIF(current_setting('app.current_tenant', true), ''), so missing context denies reads and writes.

## Security invariants

- Tenant identity is derived only from a verified stored API credential or the fixed legacy-key mapping.
- A SQLAlchemy session binds to one tenant only.
- New tenant-owned rows inherit the session tenant; explicit cross-tenant writes are rejected.
- Queries, mutations, resource lookups and job claims are tenant-scoped in application code.
- Every PostgreSQL transaction re-establishes transaction-local tenant context.
- Missing RLS context denies access. No policy uses USING (true) or WITH CHECK (true).
- Worker logs and audit events never include API keys, database credentials, or raw exception messages.
- Migrations preserve existing legacy rows and remain safe to downgrade without restoring unrestricted access.

## Verification

Focused tests prove tenant A cannot read or mutate tenant B rows and cannot insert a row under tenant B. Authentication tests prove static and managed key tenant resolution. Worker tests prove tenant context is carried into every new processing session. Migration tests prove upgrade/downgrade and PostgreSQL RLS metadata. Existing backend tests, Ruff, PostgreSQL migration CI, Gitleaks and CodeQL remain required.
