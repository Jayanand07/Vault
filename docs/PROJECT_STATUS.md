# Vault — Implemented Features & Current Status

> **Baseline Commit:** Post-`631eabe` (builds on `origin/main` `883794e`: Java 17, Spring Boot 3.2.4, PostgreSQL 15, Flyway `V1..V9`)  
> **Release Posture:** **Prototype / Pre-Production** — Batch A is complete; Batches B/C/D fixes and tests are implemented locally (pending green CI push); **Batches E–F** and pre-existing PR #4 unit-test fixes remain open.  
> **See Also:** [`FUTURE_SCOPE.md`](FUTURE_SCOPE.md) · [`SECURITY_THREATS_AND_MITIGATIONS.md`](SECURITY_THREATS_AND_MITIGATIONS.md)

---

## 1. What Is Implemented Today

### Core Architecture & Database (`vault-common`, `vault-node`, `db/migration`)
- **Two-Module Maven Build:** `vault-common` (DTOs, enums, exceptions, `ChecksumUtil`, SHA-256 hashed `ObjectKey`) and `vault-node` (Spring Boot node).
- **PostgreSQL Schema (`V1`–`V9`):**
  - `V1`–`V7`: `nodes` (`UP`/`DEGRADED`/`SUSPECT`/`DOWN`), `objects` (versioned `PENDING`/`ACTIVE`/`TOMBSTONED`/`FAILED`, normalized `checksum_sha256` `VARCHAR(64)`), `replicas`, `election_state`, `idempotency_keys`.
  - `V8`: Object metadata integrity columns (`metadata_hmac`, `metadata_hmac_key_id`) + `idx_objects_unsigned_metadata`.
  - `V9`: Scoped idempotency (`fingerprint`, `owner_token`, `lease_expires_at`) + `idx_idempotency_lease_expires`.
- **PostgreSQL-Coordinated Leader Lease:** Atomic leader election, lease renewal, and term fencing in `ElectionService` / `ElectionRepository` + `HeartbeatService`.
- **Consistent Hash Ring Placement:** `ConsistentHashRing` selects target nodes per durability tier (`STANDARD`, `HIGH`, `CRITICAL`).

### Storage, Replication & Self-Healing
- **Immutable Disk Storage (`LocalStorageService`):** Bounded 8 KB chunked streaming to `{sha256(objectId)}.v{version}.dat`, temp write + `fsync`, immutable publish without `REPLACE_EXISTING` (identical checksum is a no-op; checksum conflict throws `FileAlreadyExistsException`), pre-verified SHA-256 reads (`openVerifiedStream`), and error-propagating `deleteVersionFiles`.
- **Bounded Upload Spooling (`UploadSpooler`):** Streams incoming HTTP/S3 uploads safely with size/media-type enforcement.
- **Replication & Fencing (`ObjectService`, `MetadataService`, `ReplicationService`, `InternalController`):** Claims immutable versions under leader lease fencing; `/internal/replicate` rejects unless an `objects` row for `(objectId, version)` exists with `status = PENDING` and matching `checksum` and `term`.
- **Scoped Idempotency (`IdempotencyService`, `ApiKeyFilter`):** Scopes keys by hashed `apiKeyId` + client key, binds request `fingerprint = sha256(apiKeyId|method|path|sha256(body))` (`422` on mismatch), and refreshes `IN_PROGRESS` leases during active uploads.
- **Repair, Scrubbing & Lifecycle:**
  - `ReadRepairService` (bounded async peer repair on corrupt local reads)
  - `BackgroundScrubber` (scheduled checksum scan + orphan cleanup)
  - `RebalanceService` (leader-driven placement reconciliation with per-cycle rate limit)
  - `GarbageCollector` (deletes physical files before replica rows, propagates errors, refuses missing-node drops without cleanup, deletes `objects` rows only when zero replicas remain)
  - `AntiEntropyService` + `MerkleTree` (hourly diagnostic Merkle root check)
  - `FailurePredictionEngine` (`DEGRADED` detection) & `CorruptionGenealogyTracker` (`SUSPECT` detection)
  - `AdaptiveConsistencyEngine` (dynamic read/write consistency evaluation)

### APIs, Security, Deployment & Observability
- **APIs:** Native REST (`ObjectController`), experimental S3 adapter (`/s3/{bucket}/{key}` in `S3CompatibleController`), `ClusterController` (`/api/v1/cluster/*`), and internal endpoints (`/internal/*`).
- **Security & Container Hardening:**
  - `ApiKeyFilter` (constant-time `X-API-Key`, fail-closed), `RateLimitFilter`, `ObjectIdValidator`, `ProductionSafetyCheck`.
  - `MetadataIntegrityService` + CLI runners (`MetadataHmacBackfillRunner`, `MetadataHmacRotateKeyRunner`).
  - `Dockerfile`: non-root `vault` user + `HEALTHCHECK`.
  - `docker-compose.yml` & `InternalPortConfig`/`InternalEndpointFilter`: Prometheus (`127.0.0.1:9090`) and Grafana (`127.0.0.1:3000`) bound to localhost; `vault-internal` (`internal: true`) network + unpublished `VAULT_INTERNAL_PORT=8090` isolate `/internal/*` from host-published ports.
- **Web UI & Scripts:** Static `console.html`, `docs.html`, `index.html`; `scripts/` (`smoke_compose.sh`, `benchmark.*`, `chaos_test.*`, `load-test.js`, `vault_cli.py`, `vault_dr_audit.py`, `verify_s3_boto3.py`).
- **Automated Tests & CI (`.github/workflows/ci.yml`):** Unit/MVC/H2 regression & concurrency suites plus mandatory PostgreSQL 15 Testcontainers suites and 3-node Compose smoke test in GitHub Actions.

---

## 2. Remediation Batch Status

| Batch | Focus | Status |
| :--- | :--- | :--- |
| **Batch A (`P0-01`)** | Schema alignment (`V7`), PostgreSQL CI gate & Compose smoke | **Done** on `f119f46` (`V8`/`V9` PostgreSQL IT pending CI run after push) |
| **Batch B (`P0-02`–`P0-04`)** | Pre-verified reads/repair, immutable version `.dat` publish & `PENDING` `/internal/replicate` guard (`LocalStorageServiceTest`, `InternalControllerTest`, `VerifiedReadPeerFallbackRegressionTest`, `ObjectIdentityUploadContractRegressionTest`) | **Implemented locally; pending green CI** *(not marked Done until pushed and passing CI)* |
| **Batch C (`P0-06`)** | Physical-first GC deletion, error propagation, missing-node protection (`DeleteGcLifecycleRegressionTest`, `EarlyQuorumAndTopologyRegressionTest`) | **Implemented locally; pending green CI** *(see `EarlyQuorumAndTopologyRegressionTest` async heartbeat ordering note below)* |
| **Batch D (`P0-05`, `P1-01`)** | Scoped idempotency + `V9` fingerprint/lease (`IdempotencyScopingIntegrationTest`, `MetadataAndIdempotencyRegressionTest`, `ConcurrencyAndRaceRegressionTest`) | **Implemented locally; pending green CI** |
| **Batches E–F (`P1-02`–`P1-16`)** | Remaining auth, quorum, operational safety, and API hardening | **Open** |

### Known Open CI Blockers on Current `main`
- **Pre-existing PR #4 (`883794e`) test failures:** `SecurityDefaultsRegressionTest` (missing `vault.security.metadata-hmac.key` property), `BackgroundScrubberTest`, `MetadataServiceTest`, and `TombstoneIntegrationTest` (missing `MetadataIntegrityService` mock injection).
- **Order-dependent async flake:** `EarlyQuorumAndTopologyRegressionTest.earlyQuorumReturnsImmediatelyWhenQuorumReachedDespiteHungPeer` can hit `InsufficientQuorum` when prior async heartbeat callbacks mark `FAST_PEER_ID` `DOWN`.
- **Docker/Postgres locally:** Real PostgreSQL 15 ITs (`PostgresSchemaMigrationIntegrationTest`, `VaultPostgresIntegrationTest`) require Docker or `VAULT_IT_POSTGRES_URL` (run in GitHub Actions CI).
