# Vault — Implemented Features & Current Status

> **Baseline Branch:** `phase09-foundations` (PR `#6`, stacked on `phase0-hardening` PR `#5` / `origin/main` `883794e`: Java 17, Spring Boot 3.2.4, PostgreSQL 15, Flyway `V1..V10`; green CI run [`47552823605`](https://github.com/Jayanand07/Vault/actions/runs/47552823605) on `cc25222`)  
> **Release Posture:** **Prototype / Pre-Production** — **Batches A–D**, Phase 0.5 reliability hardening, and **Phase 0.9 Foundations** are complete and green in CI; **Batches E–F** remain open.  
> **See Also:** [`FUTURE_SCOPE.md`](FUTURE_SCOPE.md) · [`MTLS_PLAN.md`](MTLS_PLAN.md) · [`SECURITY_THREATS_AND_MITIGATIONS.md`](SECURITY_THREATS_AND_MITIGATIONS.md)

---

## 1. What Is Implemented Today

### Core Architecture & Database (`vault-common`, `vault-node`, `db/migration`)
- **Two-Module Maven Build:** `vault-common` (DTOs, enums, exceptions, `ChecksumUtil`, SHA-256 hashed `ObjectKey`) and `vault-node` (Spring Boot node).
- **PostgreSQL Schema (`V1`–`V10`):**
  - `V1`–`V7`: `nodes` (`UP`/`DEGRADED`/`SUSPECT`/`DOWN`), `objects` (versioned `PENDING`/`ACTIVE`/`TOMBSTONED`/`FAILED`, normalized `checksum_sha256` `VARCHAR(64)`), `replicas`, `election_state`, `idempotency_keys`.
  - `V8`: Object metadata integrity columns (`metadata_hmac`, `metadata_hmac_key_id`) + `idx_objects_unsigned_metadata`.
  - `V9`: Scoped idempotency (`fingerprint`, `owner_token`, `lease_expires_at`) + `idx_idempotency_lease_expires`.
  - `V10`: DB-backed API key store (`api_keys`: `id`, `name`, salted-SHA256 `key_hash`, `scopes TEXT[]`, `created_at`, `revoked_at`, `last_used_at`).
- **PostgreSQL-Coordinated Leader Lease:** Atomic leader election, lease renewal, and term fencing in `ElectionService` / `ElectionRepository` + `HeartbeatService`.
- **Consistent Hash Ring Placement:** `ConsistentHashRing` selects target nodes per durability tier (`STANDARD`, `HIGH`, `CRITICAL`).

### Storage, Replication & Self-Healing
- **Immutable Disk Storage (`LocalStorageService`):** Bounded 8 KB chunked streaming to `{sha256(objectId)}.v{version}.dat`, temp write + `fsync`, immutable publish without `REPLACE_EXISTING` (identical checksum is a no-op; checksum conflict throws `FileAlreadyExistsException`), pre-verified SHA-256 reads (`openVerifiedStream`), `replaceCorrupt` (verifies incoming SHA-256, moves corrupt replicas into `<data-dir>/quarantine/`, installs replacement via the non-overwriting path), and error-propagating `deleteVersionFiles`.
- **Bounded Upload Spooling (`UploadSpooler`):** Streams incoming HTTP/S3 uploads safely with size/media-type enforcement.
- **Replication & Fencing (`ObjectService`, `MetadataService`, `ReplicationService`, `InternalController`):** Claims immutable versions under leader lease fencing; `/internal/replicate` rejects unless an `objects` row for `(objectId, version)` exists with `status = PENDING` and matching `checksum` and `term`. `/internal/repair-push` accepts authenticated `ACTIVE` replica pushes matching metadata checksums and delegates to `LocalStorageService.replaceCorrupt`.
- **Scoped Idempotency (`IdempotencyService`, `ApiKeyFilter`):** Scopes keys by hashed `apiKeyId` + client key, binds request `fingerprint = sha256(apiKeyId|method|path|sha256(body))` (`422` on mismatch), and refreshes `IN_PROGRESS` leases during active uploads.
- **Repair, Scrubbing & Lifecycle:**
  - `ReadRepairService` (bounded async peer repair using `LocalStorageService.replaceCorrupt` locally and `/internal/repair-push` remotely)
  - `BackgroundScrubber` (scheduled checksum scan + orphan cleanup)
  - `RebalanceService` (leader-driven placement reconciliation with per-cycle rate limit using `/internal/repair-push` for `ACTIVE` versions)
  - `GarbageCollector` (deletes physical files before replica rows, isolates per-candidate failures in `sweep()` with Micrometer counter `vault_gc_failures_total`, refuses missing-node drops without cleanup, deletes `objects` rows only when zero replicas remain)
  - `ObjectService.delete()` (commits fenced tombstone, runs `purgePriorVersions` best-effort so committed deletes never fail on async purge errors)
  - `AntiEntropyService` + `MerkleTree` (hourly diagnostic Merkle root check)
  - `FailurePredictionEngine` (`DEGRADED` detection) & `CorruptionGenealogyTracker` (`SUSPECT` detection)
  - `AdaptiveConsistencyEngine` (dynamic read/write consistency evaluation)

### APIs, Security, Deployment & Observability
- **APIs & Error Contract:** Native REST (`ObjectController`), experimental S3 adapter (`/s3/{bucket}/{key}` in `S3CompatibleController`), `ClusterController` (`/api/v1/cluster/*`), `AdminKeyController` (`/api/v1/admin/keys`), and internal endpoints (`/internal/*`). Native API errors return JSON `{code, message, requestId}`; `/s3/**` routes return S3 XML `<Error>` with `<RequestId>`. `RequestCorrelationFilter` propagates `X-Request-Id` on all HTTP responses and SLF4J MDC `requestId` logs (`VaultExceptionHandler` + `ErrorResponses`).
- **Security & Container Hardening:**
  - `ApiKeyFilter` & `ApiKeyService`: validates hashed scoped `api_keys` (salted SHA-256, `read`/`write`/`admin` scopes, immediate revocation via `DELETE /api/v1/admin/keys/{id}`), exposes `apiKeyId`, keeps `VAULT_API_KEYS` strictly as bootstrap admin key.
  - Rotating node secrets: `InternalController` accepts both `VAULT_NODE_SECRET` and comma-separated `VAULT_NODE_SECRET_PREVIOUS` in constant time (`ProductionSafetyCheck` rejects defaults); internal mTLS roadmap documented in [`MTLS_PLAN.md`](MTLS_PLAN.md).
  - `RateLimitFilter`, `ObjectIdValidator`, `ProductionSafetyCheck`, `MetadataIntegrityService` + CLI runners (`MetadataHmacBackfillRunner`, `MetadataHmacRotateKeyRunner`).
  - `.gitattributes` enforces `* text=auto eol=lf`; `spring.task.scheduling.enabled` defaults to `true` in `application.yml` & Docker; `scripts/smoke_compose.sh` fails closed when required secrets are missing.
  - `Dockerfile`: non-root `vault` user + `HEALTHCHECK`.
  - `docker-compose.yml` & `InternalPortConfig`/`InternalEndpointFilter`: Prometheus (`127.0.0.1:9090`) and Grafana (`127.0.0.1:3000`) bound to localhost; `vault-internal` (`internal: true`) network + unpublished `VAULT_INTERNAL_PORT=8090` isolate `/internal/*` from host-published ports.
- **Web UI & Scripts:** Static `console.html`, `docs.html`, `index.html`; `scripts/` (`smoke_compose.sh`, `chaos_compose_leader_kill.py`, `soak_compose.py`, `chaos_test.*`, `benchmark.*`, `load-test.js`, `vault_cli.py`, `vault_dr_audit.py`, `verify_s3_boto3.py`).
- **Automated Tests & CI (`.github/workflows/ci.yml`):** Unit/MVC/H2 regression, self-healing, concurrency, API key store & error contract suites, mandatory PostgreSQL 15 integration & `V1..V10` (`V8 -> V9 -> V10`) schema migration suites (`-Dvault.postgres-it.required=true`), `smoke_compose.sh` missing-secret failure check, 3-node Compose smoke test, 3-node Compose leader-kill chaos test, and 5-minute 3-node Compose random-node soak/chaos test (`soak_compose.py`) in GitHub Actions.

---

## 2. Remediation Batch Status

| Batch | Focus | Status |
| :--- | :--- | :--- |
| **Batch A (`P0-01`)** | Schema alignment (`V7`), PostgreSQL CI gate & Compose smoke | **Done** (`f119f46`, re-verified in CI run `47547107382`) |
| **Batch B (`P0-02`–`P0-04`)** | Pre-verified reads/repair, immutable version `.dat` publish, quarantine self-healing (`/internal/repair-push`), & `PENDING` `/internal/replicate` guard (`LocalStorageServiceTest`, `InternalControllerTest`, `VerifiedReadPeerFallbackRegressionTest`, `SelfHealingRegressionTest`, `ObjectIdentityUploadContractRegressionTest`) | **Done** (verified in CI run [`47547107382`](https://github.com/Jayanand07/Vault/actions/runs/47547107382)) |
| **Batch C (`P0-06`)** | Physical-first GC deletion, per-candidate isolation + `vault_gc_failures_total`, best-effort delete prior-version purge, missing-node protection, deterministic early-quorum tests (`DeleteGcLifecycleRegressionTest`, `EarlyQuorumAndTopologyRegressionTest`) | **Done** (verified in CI run [`47547107382`](https://github.com/Jayanand07/Vault/actions/runs/47547107382)) |
| **Batch D (`P0-05`, `P1-01`)** | Scoped idempotency + `V9` fingerprint/lease (`IdempotencyScopingIntegrationTest`, `MetadataAndIdempotencyRegressionTest`, `ConcurrencyAndRaceRegressionTest`, `PostgresSchemaMigrationIntegrationTest`, `chaos_compose_leader_kill.py`) | **Done** (verified in CI run [`47547107382`](https://github.com/Jayanand07/Vault/actions/runs/47547107382)) |
| **Phase 0.9 Foundations** | LF `.gitattributes` + fail-closed `smoke_compose.sh` + scheduling default; `V10` `api_keys` store + `/api/v1/admin/keys`; rotating node secrets + `MTLS_PLAN.md`; JSON/S3 XML error contract + `X-Request-Id`; `soak_compose.py` (30m / 5m CI) | **Done** (verified in CI run [`47552823605`](https://github.com/Jayanand07/Vault/actions/runs/47552823605)) |
| **Batches E–F (`P1-02`–`P1-16`)** | Remaining auth, quorum, operational safety, and API hardening | **Open** |

### Phase 0.5 & 0.9 Resolution Notes
- **PR #5 (`phase0-hardening`):** Fixed PR #4 test wiring, made `EarlyQuorumAndTopologyRegressionTest` deterministic, verified `V8 -> V9` migration, quarantine self-healing, GC resilience, Prometheus/network isolation, and `chaos_compose_leader_kill.py`.
- **PR #6 (`phase09-foundations`):** Verified `V1..V10` (`api_keys` `TEXT[]` + Hibernate validate) on live PostgreSQL 15, missing-secret rejection in `smoke_compose.sh`, API key issuance/scoping/immediate revocation (`ApiKeyStoreIntegrationTest`), rotating node secrets (`InternalControllerTest`), JSON/S3 XML error & `X-Request-Id` contracts (`ErrorContractAndRequestIdIntegrationTest`), and 5-minute 3-node Compose random-node soak/chaos (`soak_compose.py`) in CI run [`47552823605`](https://github.com/Jayanand07/Vault/actions/runs/47552823605).
