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
1. Quiesce writes or note exact PITR timestamp.
2. Back up PostgreSQL (`pg_dump` or base backup + WAL archiving).
3. Snapshot each node's `vault-data-*` volume (keeping `objects/`, `tombstones/`, and `quarantine/`).
4. Back up `VAULT_METADATA_HMAC_KEY`, `VAULT_S3_MASTER_KEY`, and keyring env vars in your external KMS/secrets manager (never alongside the DB backup).
5. On restore, start PostgreSQL first, verify `SELECT COUNT(*) FROM objects;`, bring up nodes with matching keys, and verify sample reads with SHA-256 checks.

## 3. Rolling Upgrades & Flyway Migrations (`V1..V19`)
1. Back up PostgreSQL before upgrading.
2. Flyway 10 runs automatically on startup (`V1..V19` are additive/forward-only; verify `flyway_schema_history`).
3. Roll follower nodes first, confirm `/actuator/health` is `UP`, then roll the leader so a standby assumes leadership cleanly (graceful shutdown enabled).
4. Optional security & platform features:
   - **Internal mTLS (`8090`):** generate certs via `scripts/gen_internal_mtls_certs.sh`, set `VAULT_INTERNAL_MTLS_ENABLED=true`, rollout Phase A with `VAULT_INTERNAL_MTLS_CLIENT_AUTH=want`, then flip to `need` (+ Prometheus scraper TLS client cert). Use `docker-compose.ha-mtls.yml` for self-hosted HA deployments.
   - **Single-Host SSD Profile:** use `docker-compose.single-ssd.yml` with `VAULT_SSD_DATA_DIR` pointing at your dedicated host SSD mount.
   - **JWT / OIDC (Supabase):** enable with `VAULT_JWT_ENABLED=true`, HTTPS `VAULT_JWT_JWKS_URI`, and `VAULT_JWT_ISSUER` (enforced by `ProductionSafetyCheck`).
   - **Bucket ACLs:** set `VAULT_ENFORCE_BUCKET_ACLS=true` to isolate buckets by owner credential (`GET /api/v1/admin/audit-events` captures administrative & denial events).
   - **Envelope Encryption (`VLTENC01`):** set `VAULT_ENCRYPTION_ENABLED=true`, `VAULT_ENCRYPTION_MASTER_KEY_ID`, and `VAULT_ENCRYPTION_MASTER_KEY` (`>= 256-bit` hex/Base64); rotate via `VAULT_ENCRYPTION_VERIFICATION_KEYS`. External HashiCorp Vault Transit KMS is available via `VaultTransitKmsProvider`.
   - **Metadata HMAC v2:** new writes automatically sign with `v2:` (`vault.object-meta.v2`) binding `tenantId`, `customMetadata`, `retentionUntil` (UTC microsecond-normalized), and `legalHold`; legacy `v1` rows continue verifying cleanly.
   - **Prometheus Alerts:** `prometheus.yml` loads `/etc/prometheus/alerts.yml` (`prometheus/alerts.yml`) covering node reachability, frequent elections, metadata HMAC failures, GC errors, replication failure rate, and HTTP 5xx ratio.

## 4. Capacity & Sizing Baseline
- **JVM Heap:** Default streaming uses 8 KiB buffers + 1 in-flight chunk spool file in `<data-dir>/tmp`. CI verifies 1 GiB chunked streaming stays `< 384 MiB` peak heap (`~155–244 MiB` measured).
- **Disk Headroom:** Keep `>= 20%` free disk per volume and configure `VAULT_MIN_FREE_DISK_BYTES` >= `2 * chunk-size-bytes`.
- **Single-PG Limit:** Current architecture uses a single `election_state(id=1)` row and single leader write path; plan shard/multi-leader placement groups before exceeding ~1,000 write TPS or multi-million object counts.
