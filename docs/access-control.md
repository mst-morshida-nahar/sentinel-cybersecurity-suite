# API Access Control and Service Credentials

All `/api/v1/*` operations require `X-API-Key`. Authentication identifies a service credential and its immutable tenant ID; route-level authorization then checks its role and the exact HTTP method and FastAPI route template. The tenant ID comes from verified credential storage, never from a request header, path, query parameter or JSON body. Any protected route missing from the permission map is administrator-only.

## Roles

| Role | Intended use | Capabilities |
|---|---|---|
| `admin` | Platform bootstrap and administration | All API operations, including credential lifecycle |
| `analyst` | Security analysis | Read inventory/evidence, run assessments, enqueue jobs, scan submitted text and read audit |
| `asset_manager` | Authorized inventory operations | Analyst read/assessment operations plus asset registration/update, remediation updates, job cancellation and retry |
| `auditor` | Independent review | Read dashboard, assets, assessments, jobs, remediation, controls, audit and bounded exports |
| `read_only` | Monitoring integrations | Read dashboard, assets, assessments, jobs, remediation and controls |

Permissions are enforced in the shared API-key dependency, so the same policy covers the main API and assessment-job router. The frontend is not a security boundary; server-side authorization remains authoritative.

## Bootstrap and environment credentials

Legacy SENTINEL_API_KEY and comma-separated SENTINEL_API_KEYS remain backward compatible and are treated as administrator credentials for the reserved LEGACY_TENANT_ID workspace (00000000-0000-4000-8000-000000000001). Environment-managed role credentials are also mapped to that legacy tenant. They cannot select another workspace. During zero-downtime rotation, configure both keys, move clients, then remove the previous key and restart the service.

Optional role-scoped static service credentials are configured with `SENTINEL_API_CREDENTIALS_JSON`:

```json
[
  {
    "id": "nightly-analyst",
    "key": "<at-least-32-random-characters>",
    "role": "analyst"
  },
  {
    "id": "audit-export",
    "key": "<a-different-at-least-32-character-secret>",
    "role": "auditor"
  }
]
```

IDs must be unique, role names must be supported, keys must be at least 32 characters and no key may be reused. In production, a strong bootstrap administrator credential is required. Never commit real keys to the repository; supply them through an external secret manager or protected deployment environment.

## Database-managed credentials

Only an administrator can list, create or revoke managed credentials.

### Create

```http
POST /api/v1/credentials
X-API-Key: <admin-service-key>
Content-Type: application/json

{
  "label": "Nightly posture analyst",
  "role": "analyst",
  "expires_at": "2027-06-01T00:00:00Z"
}
```

`expires_at` is optional. When omitted, the API sets a 90-day expiry. When present, it must include a timezone, be in the future and be no more than 365 days ahead. Active managed credentials are capped at 250.

The creation response includes the raw secret exactly once and sends `Cache-Control: no-store` and `Pragma: no-cache`. Copy it into the intended secret manager immediately. The database stores only its SHA-256 digest and a short display prefix, plus its tenant_id. The digest and raw secret are never included in API list responses or credential audit details. A successful managed-key lookup resolves that stored tenant and binds the request's SQLAlchemy session to it.

### List

```http
GET /api/v1/credentials
X-API-Key: <admin-service-key>
```

The list contains credential IDs, labels, roles, display prefixes, lifecycle status, creation time and last-use time. It never returns the secret or digest.

### Revoke

```http
POST /api/v1/credentials/<credential-id>/revoke
X-API-Key: <backup-admin-key>
```

Revocation is immediate for subsequent API calls. A database-managed credential cannot revoke itself; use a separate administrator credential to avoid locking out the only active administrator.

Every authenticated use checks the managed credential's revocation and expiry state. Last-used timestamps are persisted. Creation and revocation append hash-linked audit events that record identifiers and role metadata only.

## Identity endpoint

```http
GET /api/v1/me
X-API-Key: <service-key>
```

Returns credential ID, role, credential source and granted permission names. It never reveals the raw key or digest.

## Tenant isolation enforcement

Every verified API principal carries a tenant_id. The request database session is bound to that tenant exactly once; an attempt to switch tenant inside the same session fails. SQLAlchemy query criteria scope tenant-owned ORM reads and writes, and flush-time guards reject rows whose tenant_id differs from the session. Objects loaded before authentication cannot be retained across the tenant-binding boundary.

For PostgreSQL, an after_begin session hook sets app.current_tenant using transaction-local set_config(..., true). This is reapplied for every new transaction, including after commit/rollback, so a pooled connection cannot retain a prior request's tenant context. The database policy independently compares each operational row's tenant_id to that transaction setting.

Alembic revision 0007_tenant_rls_enforcement and the matching Supabase SQL migration enforce and FORCE RLS on assets, assessments, assessment_jobs, remediation_tasks, audit_events, tenant_memberships, company_profiles and company_domain_challenges. The migration removes every older policy on those tables before creating a permissive tenant-access policy plus a restrictive tenant-guard policy; the restrictive guard prevents a later broad permissive policy from widening access. Absent tenant context denies reads and writes. The Supabase bootstrap baseline no longer creates USING (true) policies. These migration files are repository changes and require a separate, reviewed database-owner application; this GitHub-only change does not alter a live database.

The api_credentials table intentionally remains outside RLS because credential hash lookup occurs before the tenant can be known. It remains private to the backend database role and is scoped by SQLAlchemy after authentication. Never expose the private sentinel schema through the Supabase Data API or grant browser clients direct database credentials.
## Database credential trust boundary

The database policy consumes a transaction-local app.current_tenant value written by the trusted backend. This protects against missing application filters and accidental cross-tenant ORM queries. It does not prove tenant identity cryptographically to PostgreSQL: a process holding the sentinel_app database credential can set that custom GUC to another tenant. Protect the database URL as a high-impact server-side secret, limit it to the API and worker runtime, and never expose it to browsers or customer-controlled code. A database credential compromise must be treated as potential access to all workspace data.

## Limitations and production requirements

This release provides service-to-service RBAC and tenant isolation, not human identity. It does not provide OIDC/SAML federation, MFA, browser login sessions, per-human audit attribution, per-credential custom quotas or external key custody. Environment credentials remain plaintext in deployment configuration and need secret-manager protection. Database-managed credential hashes are SHA-256 digests of high-entropy random secrets; the system does not claim password-style slow hashing is necessary for these random API tokens.

Keep a separately controlled bootstrap admin key available for managed-key recovery. Review route-to-permission mappings whenever a protected endpoint is added. Unknown routes intentionally fail closed to administrator access.
