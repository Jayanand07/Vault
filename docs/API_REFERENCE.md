# Vault: API Reference & S3 Compatibility Matrix

> **Comprehensive interface documentation for Amazon S3 SDKs, cURL, and native HTTP microservices.**

---

## 1. S3 Compatibility Matrix (`/s3/{bucket}/{key}`)

Vault exposes a path-style Amazon S3-compatible endpoint at `/s3` authenticated via **AWS Signature Version 4** (`Authorization: AWS4-HMAC-SHA256` header and presigned query-string URLs, region configurable via `vault.s3.region`, default `us-east-1`, service `s3`, 15-minute clock skew window). Verified in CI against unmodified **`boto3`** (default checksums and `when_required`) and **`aws-cli`**.

*   **S3 Credentials Management (Admin API):**
    *   `POST /api/v1/admin/s3-credentials` (requires `admin` API key scope): issues an S3 `accessKeyId` + `secretAccessKey` (secret shown once, encrypted at rest with AES-256-GCM using `VAULT_S3_MASTER_KEY`).
    *   `GET /api/v1/admin/s3-credentials`: lists active/revoked credential metadata (never exposes secrets).
    *   `DELETE /api/v1/admin/s3-credentials/{accessKeyId}`: immediately revokes the credential.
*   **Legacy Header Flag:** `vault.s3.legacy-api-key-auth` controls `X-API-Key` fallback on `/s3/**` (defaults to `false` outside the `dev` profile; rejected with `403 AccessDenied` XML in production).
*   **S3 Error Contract:** Errors under `/s3` return standard S3 XML `<Error>` payloads (`SignatureDoesNotMatch`, `InvalidAccessKeyId`, `RequestTimeTooSkewed`, `AccessDenied`, `EntityTooLarge`, `InsufficientStorage`, `NoSuchKey`, `NoSuchBucket`, `NoSuchUpload`, `InvalidPart`, `InvalidPartOrder`) with `<RequestId>` matching `X-Request-Id`.

| Operation / Feature | S3 Protocol Command | Vault Support | Notes |
| :--- | :--- | :---: | :--- |
| **Bucket Operations** | `CreateBucket`, `HeadBucket`, `ListBuckets`, `DeleteBucket` | ✅ Supported | Backed by `s3_buckets` (`V12`); `DeleteBucket` requires empty bucket |
| **Put Object** | `PUT /s3/{bucket}/{key}` | ✅ Supported | Supports `x-amz-content-sha256` hex SHA-256, `UNSIGNED-PAYLOAD`, and `aws-chunked` (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`, `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`, `STREAMING-UNSIGNED-PAYLOAD-TRAILER`) with `CRC32`/`CRC32C`/`SHA256`/`CRC64NVME` trailer verification; `ETag` is MD5 hex; streams into 64 MiB chunks (`V14`) up to `vault.storage.max-object-size-bytes` (**5 GiB** default, `413 EntityTooLarge` over limit, `507 InsufficientStorage` on disk-headroom/quota breach) |
| **Get Object & Range** | `GET /s3/{bucket}/{key}` | ✅ Supported | Per-chunk SHA-256 pre-verified streaming download; supports `Range: bytes=...` across chunk boundaries (`206 Partial Content` + `Content-Range`, `416` on invalid range) |
| **Head Object** | `HEAD /s3/{bucket}/{key}` | ✅ Supported | Returns `Content-Length`, `Content-Type`, `ETag`, `Last-Modified`, and `x-amz-meta-sha256` |
| **Delete Object** | `DELETE /s3/{bucket}/{key}` | ✅ Supported | Fenced tombstone version creation across quorum |
| **Copy Object** | `PUT /s3/{bucket}/{key}` (`x-amz-copy-source`) | ✅ Supported | Server-side verified copy across/within buckets |
| **List Objects V2** | `GET /s3/{bucket}?list-type=2` | ✅ Supported | Supports `prefix`, `delimiter` (`CommonPrefixes`), `max-keys`, `continuation-token` |
| **Multipart Uploads** | `CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload`, `AbortMultipartUpload`, `ListParts` | ✅ Supported | Parts stream directly into quorum-replicated `object_chunks` (`V14`); `CompleteMultipartUpload` is a metadata-only commit (`chunk_order`, zero byte reassembly), validated ascending part order + ETag, composite `"<md5>-<N>"` ETag; `AbortMultipartUpload` and abandoned-upload GC immediately purge staged chunks and release quota reservations; returns `413 EntityTooLarge` XML over `vault.storage.max-object-size-bytes` (**5 GiB** default) |
| **AWS Signature V4** | Header Auth & Presigned URLs | ✅ Supported | Constant-time signature verification; transparent follower-to-leader forwarding for writes & multipart calls |

---

## 2. Native REST API (`/api/v1/...`)

Slash-containing object keys (e.g., `reports/q3-summary.pdf`) are supported both via the canonical query form (`/api/v1/objects?key=reports/q3-summary.pdf`, `/api/v1/objects/inspect?key=reports/q3-summary.pdf`) and unencoded multi-segment paths (`/api/v1/objects/reports/q3-summary.pdf`). Avoid percent-encoded slashes (`%2F`), which Tomcat rejects.

### A. Objects API

#### 1. Upload Object
*   **Method**: `PUT /api/v1/objects?key={objectId}` or `PUT /api/v1/objects/{objectId...}`
*   **Headers**:
    *   `X-API-Key`: Required (configured via `VAULT_API_KEYS`, or explicit `dev` profile)
    *   `X-Vault-Durability`: `STANDARD` | `CRITICAL` | `TEMPORARY` (default: `STANDARD`)
    *   `X-Idempotency-Key`: Optional UUID/string for safe retries (24h TTL; leader atomically claims after `307` redirect checks, replays cached `201` responses, and releases transient `409`/`507`/`500` claims so retries succeed)
    *   `Content-Type`: Binary media type (e.g., `application/octet-stream`); `multipart/form-data` and `application/x-www-form-urlencoded` are rejected with `415 Unsupported Media Type`
*   **Body**: Raw binary payload up to **5 GiB** (`vault.storage.max-object-size-bytes`, streamed in `vault.storage.chunk-size-bytes` = 64 MiB chunks via an 8 KB read buffer; oversized bodies return `413 Payload Too Large`)
*   **Storage Guards & Quotas (`507 Insufficient Storage`)**:
    *   `vault.storage.min-free-disk-bytes` (default `268435456` / 256 MiB): checked against `vault.node.data-dir` (walking to nearest existing parent, falling back to `java.io.tmpdir` if blank) on both leader and replicas (`/internal/replicate`, returning `507` if breached).
    *   `vault.storage.max-per-key-bytes` (default `10737418240` / 10 GiB): caps `inflightPending + incomingBytes` for a single object key so equal-size overwrites do not return `507` while superseded versions await GC.
    *   `vault.storage.max-per-credential-bytes` (default `21474836480` / 20 GiB): enforced via PostgreSQL `credential_usage` (`V15`), tracking committed `used_bytes` plus in-flight `reserved_bytes` across all keys owned by an API key or `s3:<accessKeyId>`. Reservations release immediately on rollback/abort and `used_bytes` decrements when GC purges superseded or tombstoned `ACTIVE` versions.
*   **Response (201 Created)**:
    *   JSON body with `objectId`, `checksum`, `size` (`409 Conflict` if the leader lease expires or is superseded before commit, `507` on insufficient replication quorum or quota/disk-headroom exhaustion)

#### 2. Download Object
*   **Method**: `GET /api/v1/objects?key={objectId}` or `GET /api/v1/objects/{objectId...}`
*   **Headers**: `X-API-Key`
*   **Response (200 OK)**: Raw binary file stream with `X-Vault-Checksum` and `X-Vault-Version` headers.

#### 3. Inspect Object (Health & Replica Placement)
*   **Method**: `GET /api/v1/objects/inspect?key={objectId}` or `GET /api/v1/objects/{objectId...}/inspect`
*   **Headers**: `X-API-Key`
*   **Response (200 OK)**:
```json
{
  "objectId": "reports/q3-summary.pdf",
  "version": 1,
  "sizeBytes": 204800,
  "checksumSha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "durabilityTier": "STANDARD",
  "chunked": false,
  "chunkCount": 1,
  "expectedReplicas": 3,
  "actualReplicas": 3,
  "healthyReplicas": 3,
  "degradedPlacement": false,
  "storagePath": "objects/...",
  "status": "ACTIVE",
  "createdAt": "2026-12-22T10:00:00Z",
  "replicaLocations": [
    { "nodeId": "11111111-1111-1111-1111-111111111111", "address": "vault-node-1:8080", "checksum": "...", "status": "HEALTHY", "verified": true }
  ]
}
```

#### 4. List Objects
*   **Method**: `GET /api/v1/objects?prefix={prefix}&limit={limit}&page={page}`
*   **Headers**: `X-API-Key`
*   **Response**: `{ "objects": [{ "objectId", "version", "size", "checksum", "tier", "chunked", "chunkCount", "contentType", "createdAt" }], "total", "page", "totalPages" }`

#### 5. Delete Object
*   **Method**: `DELETE /api/v1/objects?key={objectId}` or `DELETE /api/v1/objects/{objectId...}`
*   **Headers**: `X-API-Key`
*   **Response**: `204 No Content`

### A2. Admin API Keys (`/api/v1/admin/keys`)
*   `POST /api/v1/admin/keys` (`admin` scope): `{ "name", "scopes": ["read","write","admin"] }` → `201 Created` (raw `key` shown once).
*   `GET /api/v1/admin/keys` (`admin` scope): lists key metadata (`id`, `name`, `scopes`, `createdAt`, `revokedAt`, `lastUsedAt`).
*   `DELETE /api/v1/admin/keys/{id}` (`admin` scope): revokes key immediately (`204 No Content`).

### B. Cluster Coordination API
*   `GET /api/v1/cluster/leader` (`read` scope): returns `{ "leaderId", "leaderAddress" }` or `503`.

#### 1. Cluster Status & Topology
*   **Method**: `GET /api/v1/cluster/status`
*   **Response**:
```json
{
  "leaderId": "11111111-1111-1111-1111-111111111111",
  "leaderAddress": "vault-node-1:8080",
  "term": 1,
  "activeNodeCount": 3,
  "nodes": [
    { "nodeId": "11111111-1111-1111-1111-111111111111", "address": "vault-node-1:8080", "isLeader": true },
    { "nodeId": "22222222-2222-2222-2222-222222222222", "address": "vault-node-2:8080", "isLeader": false },
    { "nodeId": "33333333-3333-3333-3333-333333333333", "address": "vault-node-3:8080", "isLeader": false }
  ]
}
```

### C. Platform, Versioning, WORM, Trash, Sync & Share APIs (`V18`)
All `/api/v1/**` routes accept `X-API-Key` or (when `VAULT_JWT_ENABLED=true`) `Authorization: Bearer <RS256/ES256 JWT>` verified against `VAULT_JWT_JWKS_URI`.

*   `GET /api/v1/buckets`: lists only the caller's owned buckets (all buckets for admins/unrestricted callers).
*   `PUT /api/v1/buckets/{bucket}`: creates an owned bucket (rejects taking over existing or unowned buckets for non-admins).
*   `GET /api/v1/platform/versions?key={objectId}`: lists `ACTIVE`/`TOMBSTONED` versions (newest first).
*   `POST /api/v1/platform/restore?key={objectId}&version={n}` (leader-only): restores an active prior version as the new latest version (`201 Created`; emits transactional `OBJECT_RESTORE` webhook event).
*   `PUT /api/v1/platform/metadata?key={objectId}`: sets JSON key/value custom metadata (max 32 keys, 8 KiB total).
*   `PUT /api/v1/platform/retention?key={objectId}`: updates WORM `{ "retentionUntil", "legalHold" }` (non-admin cannot shorten active lock or release legal hold; protected writes/deletes return `403 RETENTION_LOCKED`).
*   `GET /api/v1/platform/search?q={term}&prefix={prefix}&limit={n}`: escaped `LIKE` search across keys and JSON custom metadata (bucket-scoped `prefix=<bucket>/` required for isolated users).
*   `GET /api/v1/sync/changes?cursor={seq}&limit={n}`: monotonic `change_seq` delta feed filtered strictly by the caller's owned buckets (all buckets for admins).
*   `PUT /api/v1/buckets/{bucket}/soft-delete`: `{ "retentionDays": 0..365 }` (retains prior versions on delete when `> 0`; default buckets purge immediately).
*   `POST|GET /api/v1/buckets/{bucket}/lifecycle` & `DELETE /api/v1/buckets/{bucket}/lifecycle/{ruleId}`: bucket lifecycle rule CRUD.
*   `POST /api/v1/shares`: `{ "objectId", "ttlSeconds", "maxDownloads", "allowDownload", "password" }` → `201 Created` (raw token returned once; SHA-256 hash stored; bucket-owner enforced).
*   `GET /api/v1/shares?key={objectId}` & `DELETE /api/v1/shares/{id}`: lists share summaries (no tokens/passwords) and revokes immediately (bucket-owner or admin enforced).
*   `HEAD|GET /s/{token}` (public, rate-limited, sandboxed CSP; optional `X-Share-Password` header and `?download=true`): `HEAD` returns `200` without consuming download cap; `GET` streams shared object (`404` unknown, `410` expired/revoked, `403` bad password, `429` download limit exceeded).

### D. Admin Multi-Tenancy, Audit Log, CMEK & Signed Webhooks (`V17`–`V20`, `admin` scope)
*   `GET /api/v1/admin/audit-events?beforeId={id}&action={action}&limit={n}`: paginated read-only view over append-only `audit_events`.
*   `POST|GET /api/v1/admin/tenants`: registers and lists tenants (`slug`, `name`, `planTier`, `quotaBytes`).
*   `PUT /api/v1/admin/tenants/{id}/kms-key`: `{ "kmsKeyAlias": "..." }` assigns/clears per-tenant CMEK/BYOK key alias applied during writes on leader and replicas (`objects.kms_key_id`, `V20`).
*   `POST|GET /api/v1/admin/webhooks` & `DELETE /api/v1/admin/webhooks/{id}`: SSRF-safe webhook CRUD (signing secret encrypted at rest with AES-256-GCM, returned once as `whsec_...`). Real `OBJECT_PUT`, `OBJECT_DELETE`, `OBJECT_RESTORE`, `SHARE_LINK_CREATE`, and `SHARE_LINK_REVOKE` events enqueue atomically in the DB transaction and dispatch leader-only with lease-claim recovery.
*   `POST /api/v1/admin/webhooks/{id}/test` & `GET /api/v1/admin/webhooks/{id}/deliveries?limit={n}`: delivers signed `PING` (`X-Vault-Signature: t=<epoch>,v1=<hmac-sha256>`) and inspects delivery/retry status.
