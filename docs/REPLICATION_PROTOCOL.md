# Vault: Replication Protocol & Quorum Specification

> **Specification of replica placement, quorum equations, consistency levels, and the end-to-end write pipeline.**

---

## 1. Durability Tiers & Quorum Equations

Vault provides configurable durability on a per-object or per-bucket basis via the `X-Vault-Durability` HTTP header.

| Tier | Total Replicas ($N$) | Write Quorum ($W$) | Read Quorum ($R$) | Consistency Guarantee | Target Use Case |
| :--- | :---: | :---: | :---: | :--- | :--- |
| **`CRITICAL`** | 5 | 3 | 2 *(3 when `STRONG`)* | **Write quorum $W=3$; `R = floor(N/2) + 1 = 3` on `STRONG` reads** (`W + R = 6 > 5`) | Financial documents, legal contracts, authentication keys |
| **`STANDARD`** | 3 | 2 | 1 *(2 when `STRONG`)* | **Write quorum $W=2$; `R = 2` on `STRONG` reads** (`W + R = 4 > 3`) | General application files, images, PDFs, user uploads |
| **`TEMPORARY`**| 1 | 1 | 1 | **Eventual / Single Node** | Ephemeral caches, transcode intermediate files, logs |

### Quorum Math & Early-Quorum Completion
*   **Write Success Condition**: An upload or tombstone returns success **immediately** once:
    $$\text{Acks} \ge W$$
    without blocking for straggler/hung peers beyond the quorum threshold (`ReplicationService.awaitQuorum`). Conversely, if fewer than $W$ eligible non-degraded target nodes exist on the ring (or remaining uncompleted peers cannot mathematically reach $W$), the request fails fast with `507 Insufficient Quorum`.
*   **Read Quorum Note**: On reads where `AdaptiveConsistencyEngine` selects `STRONG`, `ObjectController` enforces `R = floor(N / 2) + 1` (i.e., `R=3` for `CRITICAL` and `R=2` for `STANDARD`), satisfying `W + R > N`. On `EVENTUAL` reads, `R` falls back to the tier baseline (`1`–`2`).
*   **Topology Sizing Note**: `CRITICAL` ($N=5, W=3$) avoids `DEGRADED` nodes and requires at least 5 eligible nodes for full $N=5$ placement. On a 3-node Compose cluster, `CRITICAL` succeeds only when all 3 nodes are non-degraded (`degradedPlacement: true`, `actualReplicas: 3 < expectedReplicas: 5`). `/api/v1/objects/inspect` reports true `HEALTHY` verification flags per replica (including chunked objects and node addresses).
*   **Read Repair Trigger**: If a read finds a corrupt local replica (pre-read `FileChannel` SHA-256 mismatch), the node blocks corrupt bytes before HTTP `200`, falls back to verified peer streaming, and schedules deduplicated, bounded (`vault.repair.max-concurrent-repairs`) background read repair.

---

## 2. The 6-Stage Write Pipeline (Single-File & Chunked)

```mermaid
flowchart TD
    A["1. Client PUT / S3 Upload\n(Headers: X-Vault-Durability, X-Idempotency-Key)"] --> B["2. Leader Redirect / Atomic Idempotency + Quota + Version Claim\n(307 before claim; atomic credential_usage tryReserveBytes;\nexplicit INSERT into objects as PENDING under READ_COMMITTED + election_state row lock)"]
    B --> C["3. Bounded Chunk Streaming Spool\n(8 KB read buffer -> max 1 in-flight chunk spool file <= vault.storage.chunk-size-bytes, default 64 MiB)"]
    C --> D["4. Consistent Hash Ring Mapping\n(Determines N target nodes via MurmurHash3)"]
    D --> E["5. Per-Chunk Parallel Quorum Push\n(recordChunk under leader fence, then /internal/replicate;\nspool file deleted only after all N futures settle)"]
    E --> F{"6. All Chunks Durable & Fencing Check\nAcks >= W per chunk AND active leader lease for term?"}
    F -->|Yes| G["Commit Version\n(Status = ACTIVE, credential_usage tryCommitUsage, optional chunk_order for multipart)\nReturn HTTP 201 (REST) / 200 (S3) & cache idempotent response"]
    F -->|No| H["Rollback PENDING -> FAILED\n(Release quota reservation & idempotency claim; GC removes orphan chunks)\nReturn HTTP 409 Stale Leader or HTTP 507 Insufficient Quorum / Storage"]
```

### Chunking, Multipart & Concurrency Details (`V14`–`V15`)
*   **Single-File vs. Multi-Chunk**: Payloads fitting inside one chunk (`<= vault.storage.chunk-size-bytes`, default 64 MiB) use the legacy single-file `.v<version>.dat` layout (`chunk_size` / `chunk_count` stay `NULL`). Larger payloads split into fixed-size chunks persisted on disk as `<sha256(key)>.v<version>.c<chunkIndex>.dat` and tracked in `object_chunks` and `object_chunk_replicas`.
*   **Version Claim & Quota Concurrency**: `MetadataService.claimVersion` reserves `credential_usage` bytes via atomic conditional `UPDATE` (`tryReserveBytes`) **outside** the object-claim transaction (releasing on failure), and claims `objects` under `ISOLATION_READ_COMMITTED` with `verifyAndFenceLeaderLease` row locking on `election_state(1)` plus explicit `INSERT` (`(object_id, version)` PK). `spring.jpa.open-in-view` is `false` so HTTP threads never pin Hikari connections across replication RPCs.
*   **Deferred Chunk Spool Cleanup**: `ReplicationService.replicateChunkAndCleanup` deletes each chunk temp file inside `CompletableFuture.allOf(futures).whenComplete(...)` so the 3rd non-quorum peer never hits `NoSuchFileException` after early `W=2` quorum returns.
*   **Zero-Reassembly S3 Multipart**: `CreateMultipartUpload` claims a `PENDING` version; each `UploadPart` streams directly into replicated `object_chunks` with `allocateNextChunkIndex` running in `REQUIRES_NEW` under `FOR UPDATE` (preventing concurrent part chunk-index collisions). `CompleteMultipartUpload` performs a metadata-only commit assigning `chunk_order` and computing the composite `"<md5-of-md5s>-<N>"` ETag with zero byte copy.
*   **Replica Disk-Headroom Propagation**: If any replica returns `507 Insufficient Storage` on `/internal/replicate` and quorum is missed, `ReplicationService` surfaces `StorageQuotaExceededException` so the client receives `507` rather than a generic quorum error.

---

## 3. Tombstone & Deletion Protocol

To preserve auditability while freeing disk space safely:
1. **Soft Delete (Tombstone Creation)**:
   - Deleting a missing or already-tombstoned key is a no-op (no phantom tombstone rows created).
   - Otherwise `ObjectService.delete` claims `version + 1` in `objects` with the object's `DurabilityTier`, replicates `.tombstone` markers (`N, W`), commits `TOMBSTONED`, and then purges prior data versions per version (best-effort, catching/logging failures without failing the delete).
   - Subsequent `GET` requests observe the `TOMBSTONED` status and return HTTP 404 (`Not Found`).
2. **Garbage Collection (Leader-Only, Per-Version Replica-First)**:
   - After retention windows (`vault.gc.tombstone-ttl-hours`, `failed-version-ttl-hours`, `superseded-version-ttl-hours`), only the active cluster leader runs `GarbageCollector.sweep()`:
     a. For each eligible version (oldest `< tombstone` versions first, superseded `ACTIVE` versions, and `FAILED` versions), deletes physical chunk/object files on storage nodes and removes `object_chunk_replicas` / `replicas` rows (and `object_chunks` rows once replicas clear).
     b. Deletes the `objects` row only once all replica rows for that version are cleared (`remaining == 0`), decrementing `credential_usage.used_bytes` for purged `ACTIVE` versions (or releasing `reserved_bytes` if non-zero), avoiding foreign-key violations and preventing older versions from resurrecting.
   - `AbortMultipartUpload` and expired abandoned uploads in `GarbageCollector.sweep()` immediately purge staged chunks, replicas, metadata, and quota reservations.
