# Security Model

## Intended use

SENTINEL assesses only systems owned by the operator or explicitly authorized in writing. A configured hostname allowlist is a technical safety guard, not proof of legal authorization.

## Implemented safeguards in 0.3

- Canonical hostname normalization and exact/proper-subdomain scope checks.
- Registered asset owner, environment, criticality, approval reference and expiry.
- Assessment denial for inactive assets or expired authorization.
- DNS answer validation and literal-IP-pinned HTTPS connection.
- Hostname-bound TLS SNI, certificate verification, no redirects and bounded header-only response.
- Confidence-aware and criticality-aware explainable risk scoring.
- Finding-linked remediation tasks.
- Bounded inline secret-pattern scan; source content not persisted; matched values are not returned.
- SHA-256 hash-linked audit events and chain verifier.
- Alembic migrations; production startup runs migrations before API server startup.
- Production API docs are disabled and CORS origins are explicitly configured.
- API request bodies are capped before JSON parsing; Content-Length and streamed bodies are both enforced, with a default 512 KiB limit configurable within a bounded range.

## Known limitations

- Static environment API keys remain limited to the reserved legacy tenant; database-managed credentials carry a tenant ID and preserve tenant identity through the request.
- Audit hash chaining is tamper-evident, not immutable against a privileged database operator.
- Secret pattern coverage is intentionally limited.
- Control mapping is not regulatory certification or audit evidence.
- Human OIDC/SSO and MFA are not implemented. Service-credential tenant isolation is enforced through immutable API principals, session-level ORM criteria/write guards, transaction-local PostgreSQL context, tenant-scoped background worker sessions, composite foreign keys and the new forced-RLS migration. The hosted database still requires a reviewed owner-applied migration. Per-job disposable sandbox isolation, external audit checkpoints, dedicated secret-manager integration and a complete observability stack remain future work. A durable PostgreSQL-backed assessment queue and separate resource-bounded worker service are implemented.
- Production egress firewall/proxy, restore drills and independent penetration testing are deployment requirements, not certified by local tests.

## Responsible operation

Never add a third-party domain without written authorization. Keep production credentials outside source control. Review findings with the accountable asset owner before changing production configuration.


## Tenant RLS trust boundary

The PostgreSQL policy trusts the transaction-local app.current_tenant setting established by the trusted SENTINEL backend session. The sentinel_app login has no SUPERUSER, BYPASSRLS, role-creation or database-creation privileges, and FORCE ROW LEVEL SECURITY protects the eight tenant-owned data tables from accidental owner-level bypass.

A PostgreSQL custom GUC is not a cryptographic identity claim: any process that obtains the sentinel_app database credential can set app.current_tenant to another tenant. Therefore this RLS design prevents missing-filter and application-query mistakes, but does not contain a compromise of the database credential or trusted backend runtime. Keep the database URL server-side in a secret manager, restrict which workloads can read it, rotate it after suspected exposure, and never grant direct database access to browsers or tenants. Cryptographically signed tenant context or separate per-tenant database roles require a later design and secret-provisioning review.

