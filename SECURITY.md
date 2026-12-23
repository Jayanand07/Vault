# Security Policy

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities. Report suspected vulnerabilities privately to the repository maintainers with reproduction steps, affected component/version, and impact.

## Supported Versions

- `main` / latest `v0.5.x` tag receive security fixes.

## Operational Security Checklist

- Run **without** `SPRING_PROFILES_ACTIVE=dev` in non-local environments.
- Set strong random values (`>= 16` chars minimum; `>= 256`-bit hex/base64 for `VAULT_METADATA_HMAC_KEY` and `VAULT_S3_MASTER_KEY`).
- Keep `VAULT_INTERNAL_PORT=8090` unpublished so `/internal/*`, `/actuator/metrics`, and `/actuator/prometheus` stay off public client ports.
- Terminate TLS at a reverse proxy/ingress for external client traffic, enable PostgreSQL `sslmode=require`/`verify-full`, and enable opt-in internal mTLS (`VAULT_INTERNAL_MTLS_ENABLED=true`, `VAULT_INTERNAL_MTLS_REQUIRED=true`) per [docs/MTLS_PLAN.md](docs/MTLS_PLAN.md).
- Set `VAULT_ENFORCE_BUCKET_ACLS=true` to isolate S3 buckets by owner credential (admin scope retains cross-bucket access; legacy unowned buckets remain accessible), and review `GET /api/v1/admin/audit-events` for administrative and access-denial trails.
