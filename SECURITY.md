# Security Policy

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities. Report suspected vulnerabilities privately to the repository maintainers with reproduction steps, affected component/version, and impact.

## Supported Versions

- `main` / latest `v0.5.x` tag receive security fixes.

## Operational Security Checklist

- Run **without** `SPRING_PROFILES_ACTIVE=dev` in non-local environments.
- Set strong random values (`>= 16` chars minimum; `>= 256`-bit hex/base64 for `VAULT_METADATA_HMAC_KEY` and `VAULT_S3_MASTER_KEY`).
- Keep `VAULT_INTERNAL_PORT=8090` unpublished so `/internal/*`, `/actuator/metrics`, and `/actuator/prometheus` stay off public client ports.
- Terminate TLS at a reverse proxy/ingress for external client traffic, enable PostgreSQL `sslmode=require`/`verify-full`, and plan internal mTLS per [docs/MTLS_PLAN.md](docs/MTLS_PLAN.md).
- Vault currently uses a flat shared namespace for object access (`owner_credential_id` accounts storage quota, not bucket ACLs); enforce tenant isolation at the gateway or deploy one cluster per tenant until bucket ACLs ship.
