# SENTINEL Architecture

SENTINEL 0.3 is a defensive asset-governance and posture-operations baseline built from FastAPI, React, SQLAlchemy, Alembic and PostgreSQL/SQLite.

## Current execution path

1. Authenticate the service credential, resolve its trusted tenant ID, and bind the request session to that tenant.
2. Normalize and authorize a DNS hostname.
3. For registered assets, check active status and expiry-dated authorization.
4. Resolve DNS and reject non-global addresses.
5. Connect to a literal validated public IP while keeping hostname-bound TLS SNI and HTTP Host.
6. Read one bounded HTTPS response-header block; do not follow redirects or download the body.
7. Inspect selected headers, TLS certificate lifecycle and DNS MX/SPF/DMARC posture.
8. Normalize findings and apply explainable risk v2.
9. Persist the assessment and tenant-scoped audit event under the same authenticated tenant.
10. Create remediation tasks from actual stored findings.

## API request resource guard

All `/api/v1/*` request bodies are limited before FastAPI parses JSON. The default cap is 512 KiB and can be changed with `SENTINEL_MAX_REQUEST_BODY_BYTES` from 1 KiB through 10 MiB. The middleware rejects an oversized declared `Content-Length` before reading the body and counts streamed chunks when the length is missing or the request is chunked. Health and readiness endpoints are outside this API body policy.

## 0.3 operational modules

- Asset inventory and authorization expiry
- Web/TLS/DNS posture assessment
- Explainable risk and finding normalization
- Remediation workflow
- Operational control mapping
- Redacting inline secret-pattern scanning
- Hash-linked audit chain and verification
- Versioned database migration
- React security operations console

See the blueprint directory for target architecture, decision algorithms, threat model and roadmap.

## Browser-to-API routing

The browser console uses relative `/api` URLs. During development, Vite proxies those requests to the local FastAPI service. In Docker Compose, Nginx proxies them to the API over the internal `sentinel-web` network. This keeps browser traffic same-origin and avoids baking a deployment-specific API host into the frontend bundle.

The API retains an explicit CORS allowlist for separate authorized integrations. `Idempotency-Key` is included in the allowed request headers so browser clients can submit idempotent assessment-job requests when they use a cross-origin integration.

## Tenant and database boundary

Service credentials carry one immutable tenant ID. SQLAlchemy applies tenant criteria to tenant-owned ORM queries and rejects cross-tenant writes; transaction begin sets the PostgreSQL app.current_tenant GUC locally for that transaction. The background worker enumerates active tenants from the trusted registry and performs every claim, heartbeat, cancel, failure and result operation in the matching tenant-bound session.

Alembic revision 0007_tenant_rls_enforcement enables and forces RLS on assets, assessments, assessment_jobs, remediation_tasks, audit_events, tenant_memberships, company_profiles and company_domain_challenges. Old policies are removed before separate permissive tenant-access and restrictive tenant-guard policies are created. api_credentials is kept outside RLS because hashed-key lookup precedes tenant resolution; access to that table remains limited to the private backend database role and becomes ORM-scoped after authentication. The live database must receive the owner-applied migration before this database enforcement layer is active there.

Human OIDC/SSO, MFA and browser sessions remain out of scope. Independent immutable audit storage, a destination-enforcing egress gateway, metrics/tracing and independent penetration-testing evidence are not yet provided.
