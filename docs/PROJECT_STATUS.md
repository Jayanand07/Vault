# Vault — Implemented Features & Current Status

> **Baseline Branch:** `phase1-s3` (PR `#7`, stacked on `origin/main` `b3e3040` / PRs `#5`–`#6`: Java 17, Spring Boot 3.2.4, PostgreSQL 15, Flyway `V1..V13`; green CI run [`47792342361`](https://github.com/Jayanand07/Vault/actions/runs/47792342361) on `7c83f31`)  
> **Release Posture:** **Phase 1 S3 Verified** — **Batches A–D**, Phase 0.5 reliability hardening, **Phase 0.9 Foundations**, and **Phase 1 S3 Compatibility (SigV4 + Streaming Checksums + S3 Operations + Multipart)** are complete and green in CI (incl. unmodified `boto3` and `aws-cli`); multi-part >128 MiB chunking (Phase 2) and remaining **Batches E–F** remain open.  
> **See Also:** [`FUTURE_SCOPE.md`](FUTURE_SCOPE.md) · [`MTLS_PLAN.md`](MTLS_PLAN.md) · [`SECURITY_THREATS_AND_MITIGATIONS.md`](SECURITY_THREATS_AND_MITIGATIONS.md)

---

## 1. What Is Implemented Today

### Core Architecture & Database (`vault-common`, `vault-node`, `db/migration`)
- **Two-Module Maven Build:** `vault-common` (DTOs, enums, exceptions, `ChecksumUtil`, SHA-256 hashed `ObjectKey`) and `vault-node` (Spring Boot node).
- **PostgreSQL Schema (`V1`–`V13`):**
  - `V1`–`V7`: `nodes` (`UP`/`DEGRADED`/`SUSPECT`/`DOWN`), `objects` (versioned `PENDING`/`ACTIVE`/`TOMBSTONED`/`FAILED`, normalized `checksum_sha256` `VARCHAR(64)`), `replicas`, `election_state`, `idempotency_keys`.
  - `V8`: Object metadata integrity columns (`metadata_hmac`, `metadata_hmac_key_id`) + `idx_objects_unsigned_metadata`.
  - `V9`: Scoped idempotency (`fingerprint`, `owner_token`, `lease_expires_at`) + `idx_idempotency_lease_expires`.
  - `V10`: DB-backed API key store (`api_keys`: `id`, `name`, salted-SHA256 `key_hash`, `scopes TEXT[]`, `created_at`, `revoked_at`, `last_used_at`).
  - `V11`: Encrypted S3 credentials (`s3_credentials`: `access_key_id`, AES-256-GCM `secret_encrypted`, `key_id`, `name`, `scopes TEXT[]`, `created_at`, `revoked_at`).
  - `V12`: `objects.etag` + `s3_buckets` catalog table for S3 bucket lifecycle and `ListBuckets`.
  - `V13`: `multipart_uploads` and `multipart_parts` tables for staged S3 multipart uploads and abandoned-upload GC.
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
- **APIs & Error Contract:** Native REST (`ObjectController`), AWS SigV4 S3 adapter (`S3CompatibleController`, `AwsSigV4Verifier`, `S3PayloadDecoder`, `S3MultipartService`, `S3CatalogService`, `S3LeaderForwarder`, `InternalS3ForwardController`), `ClusterController` (`/api/v1/cluster/*`), `AdminKeyController` (`/api/v1/admin/keys`), `S3AdminCredentialController` (`/api/v1/admin/s3-credentials`), and internal endpoints (`/internal/*`). Native API errors return JSON `{code, message, requestId}`; `/s3/**` routes return S3 XML `<Error>` with `<RequestId>`. `RequestCorrelationFilter` propagates `X-Request-Id` on all HTTP responses and SLF4J MDC `requestId` logs (`VaultExceptionHandler` + `ErrorResponses`). `WebConfig` excludes `/s3/**`, `/api/v1/objects/**`, and `/internal/**` from `OrderedFormContentFilter` so raw `PUT` bodies with `application/x-www-form-urlencoded` are never consumed prematurely, and `PeerObjectClient.resourceForFile` safely handles 0-byte transfers.
- **Security & Container Hardening:**
  - `ApiKeyFilter` & `ApiKeyService`: validates hashed scoped `api_keys` (salted SHA-256, `read`/`write`/`admin` scopes, immediate revocation via `DELETE /api/v1/admin/keys/{id}`), exposes `apiKeyId`, keeps `VAULT_API_KEYS` strictly as bootstrap admin key.
  - `S3CredentialService` & `S3AuthenticationFilter`: encrypts S3 secret access keys at rest via AES-256-GCM (`VAULT_S3_MASTER_KEY`, rotation via `vault.s3.master-verification-keys`, enforced non-default by `ProductionSafetyCheck`); verifies AWS SigV4 headers & presigned URLs in constant time (15m clock skew, configurable `vault.s3.region`, `vault.s3.legacy-api-key-auth` default `false` in prod).
  - Rotating node secrets: `InternalController` and `InternalS3ForwardController` accept both `VAULT_NODE_SECRET` and comma-separated `VAULT_NODE_SECRET_PREVIOUS` in constant time (`ProductionSafetyCheck` rejects defaults); internal mTLS roadmap documented in [`MTLS_PLAN.md`](MTLS_PLAN.md).
  - `RateLimitFilter`, `ObjectIdValidator`, `ProductionSafetyCheck`, `MetadataIntegrityService` + CLI runners (`MetadataHmacBackfillRunner`, `MetadataHmacRotateKeyRunner`).
  - `.gitattributes` enforces `* text=auto eol=lf`; `spring.task.scheduling.enabled` defaults to `true` in `application.yml` & Docker; `scripts/smoke_compose.sh` fails closed when required secrets are missing.
  - `Dockerfile`: non-root `vault` user + `HEALTHCHECK`.
  - `docker-compose.yml` & `InternalPortConfig`/`InternalEndpointFilter`: Prometheus (`127.0.0.1:9090`) and Grafana (`127.0.0.1:3000`) bound to localhost; `vault-internal` (`internal: true`) network + unpublished `VAULT_INTERNAL_PORT=8090` isolate `/internal/*` (including `/internal/s3-*`) from host-published ports.
- **Web UI & Scripts:** Static `console.html`, `docs.html`, `index.html`; `scripts/` (`smoke_compose.sh`, `chaos_compose_leader_kill.py`, `soak_compose.py`, `verify_s3_compat.py`, `chaos_test.*`, `benchmark.*`, `load-test.js`, `vault_cli.py`, `vault_dr_audit.py`, `verify_s3_boto3.py`).
- **Automated Tests & CI (`.github/workflows/ci.yml`):** Unit/MVC/H2 regression, self-healing, concurrency, API key store, S3 credential encryption, SigV4/payload modes/S3 ops/multipart, error contract suites, mandatory PostgreSQL 15 integration & `V1..V13` schema migration suites (`-Dvault.postgres-it.required=true`), `smoke_compose.sh` missing-secret failure check, 3-node Compose smoke test, 3-node Compose leader-kill chaos test, 5-minute 3-node Compose random-node soak/chaos test (`soak_compose.py`), and end-to-end unmodified `boto3` + `aws-cli` S3 verification (`verify_s3_compat.py`) in GitHub Actions.

---

## 2. Remediation Batch Status

| Batch | Focus | Status |
| :--- | :--- | :--- |
| **Batch A (`P0-01`)** | Schema alignment (`V7`), PostgreSQL CI gate & Compose smoke | **Done** (`f119f46`, re-verified in CI run `47547107382`) |
| **Batch B (`P0-02`–`P0-04`)** | Pre-verified reads/repair, immutable version `.dat` publish, quarantine self-healing (`/internal/repair-push`), & `PENDING` `/internal/replicate` guard (`LocalStorageServiceTest`, `InternalControllerTest`, `VerifiedReadPeerFallbackRegressionTest`, `SelfHealingRegressionTest`, `ObjectIdentityUploadContractRegressionTest`) | **Done** (verified in CI run [`47547107382`](https://github.com/Jayanand07/Vault/actions/runs/47547107382)) |
| **Batch C (`P0-06`)** | Physical-first GC deletion, per-candidate isolation + `vault_gc_failures_total`, best-effort delete prior-version purge, missing-node protection, deterministic early-quorum tests (`DeleteGcLifecycleRegressionTest`, `EarlyQuorumAndTopologyRegressionTest`) | **Done** (verified in CI run [`47547107382`](https://github.com/Jayanand07/Vault/actions/runs/47547107382)) |
| **Batch D (`P0-05`, `P1-01`)** | Scoped idempotency + `V9` fingerprint/lease (`IdempotencyScopingIntegrationTest`, `MetadataAndIdempotencyRegressionTest`, `ConcurrencyAndRaceRegressionTest`, `PostgresSchemaMigrationIntegrationTest`, `chaos_compose_leader_kill.py`) | **Done** (verified in CI run [`47547107382`](https://github.com/Jayanand07/Vault/actions/runs/47547107382)) |
| **Phase 0.9 Foundations** | LF `.gitattributes` + fail-closed `smoke_compose.sh` + scheduling default; `V10` `api_keys` store + `/api/v1/admin/keys`; rotating node secrets + `MTLS_PLAN.md`; JSON/S3 XML error contract + `X-Request-Id`; `soak_compose.py` (30m / 5m CI) | **Done** (verified in CI run [`47552823605`](https://github.com/Jayanand07/Vault/actions/runs/47552823605)) |
| **Phase 1 S3 Compatibility** | `V11` AES-256-GCM `s3_credentials` + `/api/v1/admin/s3-credentials`; AWS SigV4 header & presigned auth; bounded `aws-chunked` + trailer checksums; `V12` buckets + `PutObject`/`GetObject` (`Range`)/`HeadObject`/`DeleteObject`/`CopyObject`/`ListObjectsV2`; `V13` Multipart Uploads (`Create`/`UploadPart`/`Complete`/`Abort`/`ListParts`) + follower forwarding + GC; live 3-node `boto3` & `aws-cli` CI verification (`verify_s3_compat.py`) | **Done** (verified in CI run [`47792342361`](https://github.com/Jayanand07/Vault/actions/runs/47792342361)) |
| **Phase 2 & Batches E–F** | Chunked >128 MiB streaming (`object_chunks`), KMS/encryption at rest, and remaining hardening | **Open** |

### Phase 0.5, 0.9 & 1 Resolution Notes
- **PR #5 (`phase0-hardening`):** Fixed PR #4 test wiring, made `EarlyQuorumAndTopologyRegressionTest` deterministic, verified `V8 -> V9` migration, quarantine self-healing, GC resilience, Prometheus/network isolation, and `chaos_compose_leader_kill.py`.
- **PR #6 (`phase09-foundations`):** Verified `V1..V10` (`api_keys` `TEXT[]` + Hibernate validate) on live PostgreSQL 15, missing-secret rejection in `smoke_compose.sh`, API key issuance/scoping/immediate revocation (`ApiKeyStoreIntegrationTest`), rotating node secrets (`InternalControllerTest`), JSON/S3 XML error & `X-Request-Id` contracts (`ErrorContractAndRequestIdIntegrationTest`), and 5-minute 3-node Compose random-node soak/chaos (`soak_compose.py`) in CI run [`47552823605`](https://github.com/Jayanand07/Vault/actions/runs/47552823605).
- **PR #7 (`phase1-s3`):** Verified `V1..V13` migrations (`PostgresSchemaMigrationIntegrationTest`), AES-256-GCM S3 credential store + `VAULT_S3_MASTER_KEY` fail-safe (`S3CredentialsIntegrationTest`, `SecurityDefaultsRegressionTest`), AWS SigV4 + presigned URLs + special key/query canonicalization (`AwsSigV4VerifierTest`, `S3SigV4AuthIntegrationTest`), streaming `aws-chunked` & checksum trailers (`S3PayloadDecoderTest`, `S3PayloadModesIntegrationTest`), core S3 ops (`S3OperationsIntegrationTest`), multipart lifecycle + `EntityTooLarge` XML (`S3MultipartUploadIntegrationTest`), `/internal/s3-*` port isolation (`ContainerAndNetworkHardeningTest`), `OrderedFormContentFilter` raw `PUT` preservation, 0-byte transfer handling, and live 3-node `boto3` + `aws-cli` verification (`scripts/verify_s3_compat.py`) in CI run [`47792342361`](https://github.com/Jayanand07/Vault/actions/runs/47792342361).
