# Vault Operational Runbook

## 1. Alert Triage & Common Incidents

### `vault_metadata_hmac_failures_total > 0`
- **Meaning:** An `objects` row failed HMAC-SHA-256 verification (possible DB tampering, wrong `VAULT_METADATA_HMAC_KEY`, or missing old key during rotation).
- **Action:**
  1. Check node JSON logs filtered by `MetadataIntegrityException` and `requestId`.
  2. Confirm `VAULT_METADATA_HMAC_KEY_ID` and `VAULT_METADATA_HMAC_VERIFICATION_KEYS` include every key ID present in `objects.metadata_hmac_key_id`.
  3. Do **not** disable HMAC checks to bypass errors; restore compromised rows from verified backups.

### `vault_gc_failures_total` increasing
- **Action:** Inspect logs for `GC:` / `GarbageCollector` errors (`node missing from registry`, peer unreachable, or permission errors). Verify all non-decommissioned nodes in `nodes` are reachable on `VAULT_INTERNAL_PORT` (`8090`).

### HTTP `507 Insufficient Storage`
- **Causes:** Either node free disk dropped below `vault.storage.min-free-disk-bytes` (default `256 MiB`), `max-per-key-bytes` (10 GiB), or `credential_usage` hit `max-per-credential-bytes` (20 GiB).
- **Action:** Check Grafana Disk Free panel, trigger/verify GC sweep, add disk capacity, or adjust credential quota.

### Stuck Leader / Election Flap
- **Action:** Check PostgreSQL health (`pg_isready`), HikariCP active/pending connections panel, and node heartbeat logs on port `8090`. Ensure no GC/scrub spike saturates host I/O.

## 2. Backup & Restore (Coordinated PG + Volumes)
1. Run `scripts/backup_vault.sh <off-disk-backup-dir> [compose-file]` (dumps PostgreSQL via `pg_dump -Fc`, archives all 3 node `/data/vault` volumes, generates & verifies `manifest.sha256`).
2. Store backups on a **separate disk or cloud bucket**, and keep `VAULT_METADATA_HMAC_KEY`, `VAULT_S3_MASTER_KEY`, `VAULT_ENCRYPTION_MASTER_KEY`, and keyring/KMS tokens in a separate secrets manager (never inside the backup archive).
3. Restore with `scripts/restore_vault.sh <backup-snapshot-dir> [compose-file]` (verifies `manifest.sha256` before mutating PG or volumes, stops nodes, runs `pg_restore --clean --if-exists --no-owner`, restores volumes preserving UID/GID `10001:10001`, restarts nodes).
4. Rehearse a full restore on a clean host regularly; `scripts/verify_monitoring_and_backup.sh` exercises the round-trip continuously in CI.

## 3. Rolling Upgrades & Flyway Migrations (`V1..V20`)
1. Back up PostgreSQL before upgrading.
2. Flyway 10 runs automatically on startup (`V1..V20` are additive/forward-only; verify `flyway_schema_history`).
3. Roll follower nodes first, confirm `/actuator/health` is `UP`, then roll the leader so a standby assumes leadership cleanly (graceful shutdown enabled).
4. Optional security & platform features:
   - **Internal mTLS (`8090`):** generate certs via `scripts/gen_internal_mtls_certs.sh` (also exports PEM `ca.crt`, `prometheus.crt`, `prometheus.key` for `prometheus-mtls.yml`; in production `chown 65534:65534 prometheus.key` mode `600`). Set `VAULT_INTERNAL_MTLS_ENABLED=true`, rollout Phase A with `want`, then flip to `need`. Use `docker-compose.ha-mtls.yml` for self-hosted HA deployments.
   - **Single-Host SSD Profile:** use `docker-compose.single-ssd.yml` with `VAULT_SSD_DATA_DIR`. Remember all 3 nodes + PG sit on ONE disk (~0.5 TB usable on a 1.5 TB SSD at N=3; off-disk nightly backup required).
   - **JWT / OIDC (Supabase):** enable with `VAULT_JWT_ENABLED=true`, HTTPS `VAULT_JWT_JWKS_URI`, `VAULT_JWT_ISSUER`, and `VAULT_CSP_CONNECT_SRC` for browser `/app` sign-in.
   - **Reverse Proxy Headers:** `server.forward-headers-strategy` defaults to `native` (`VAULT_FORWARD_HEADERS_STRATEGY`); ensure Vault ports are reachable only through your trusted reverse proxy / localhost bind.
   - **Bucket ACLs:** set `VAULT_ENFORCE_BUCKET_ACLS=true` to isolate buckets by owner credential (`GET /api/v1/admin/audit-events` captures administrative & denial events). JWT callers are always isolated regardless of flag.
   - **Envelope Encryption (`VLTENC01`) & Vault Transit CMEK:** set `VAULT_ENCRYPTION_ENABLED=true`, `VAULT_ENCRYPTION_PROVIDER=local` (default) or `vault-transit` (`VAULT_KMS_ADDRESS`, `VAULT_KMS_DEFAULT_KEY_NAME`, `VAULT_KMS_TOKEN`; create Transit keys with `derived=true` because envelope AAD is passed as Transit `context`). Per-tenant aliases (`tenants.kms_key_alias`) are applied on leader and replicas and logged in `objects.kms_key_id` (`V20`).
   - **Metadata HMAC v2:** new writes automatically sign with `v2:` (`vault.object-meta.v2`) binding `tenantId`, `customMetadata`, `retentionUntil` (UTC microsecond-normalized), and `legalHold`; legacy `v1` rows continue verifying cleanly.
   - **Prometheus & Alertmanager:** `prometheus.yml` (and `prometheus-mtls.yml` for mTLS) loads 11 alert rules from `/etc/prometheus/alerts.yml` (incl. `VaultNodeDown`, `VaultNoLeader`, `VaultDiskNearlyFull`, `VaultDiskCriticallyFull`, `VaultInternalMtlsHandshakeFailures`, `VaultUnderReplicatedObjects`) and routes via `prom/alertmanager:v0.29.0` using `/run/secrets/alertmanager_webhook_url`.

## 4. Capacity & Sizing Baseline
- **JVM Heap:** Default streaming uses 8 KiB buffers + 1 in-flight chunk spool file in `<data-dir>/tmp`. CI verifies 1 GiB chunked streaming stays `< 384 MiB` peak heap (`~155–244 MiB` measured).
- **Disk Headroom:** Keep `>= 20%` free disk per volume and configure `VAULT_MIN_FREE_DISK_BYTES` >= `2 * chunk-size-bytes`.
- **Single-PG Limit:** Current architecture uses a single `election_state(id=1)` row and single leader write path; plan shard/multi-leader placement groups before exceeding ~1,000 write TPS or multi-million object counts.
