# Vault — Future Scope Roadmap

> **Scope:** Planned security, storage, UI, and commercial upgrades beyond [`PROJECT_STATUS.md`](PROJECT_STATUS.md).  
> **Prerequisite Gate:** Complete **Batches B–F** (`P0-02`–`P0-06`, `P1-02`–`P1-16`) on core replication, GC, and idempotency **before** adding these features. None of the items below are implemented yet.

---

## Stage 1 — Database & Metadata Security Hardening
*(Addresses [`SECURITY_THREATS_AND_MITIGATIONS.md`](SECURITY_THREATS_AND_MITIGATIONS.md) + hardening `V8` Metadata HMAC)*

- **Metadata HMAC Improvements (`V8` Follow-ups):**
  - Keep `ProductionSafetyCheck` `dev`-profile isolation intact and add `disabled` / `sign-only` / `enforce` rollout modes for existing clusters upgrading to `V8`.
  - Quarantine corrupt rows rather than failing entire `listObjects()` pages or aborting `RebalanceService.reconcile()`.
- **Close Remaining DB Trust Gaps:**
  - Move signing keys out of `.env` files into an external KMS / secret manager.
  - Extend integrity protection beyond `objects` (`replicas` verification, version-deletion/rollback protection, append-only audit logs).
  - Enforce least-privilege PostgreSQL runtime roles (no DDL/superuser), automated WAL archiving + PITR backups, and TLS (`sslmode=verify-full`).
- **Transport Encryption:** TLS 1.3 for client/S3 traffic and mTLS for `/internal/*` node-to-node replication and repair.

---

## Stage 2 — Local Storage Encryption at Rest (`LocalStorageService`)
Currently, replicas are stored as plaintext `.dat` files on node disks.

- **Envelope Encryption (AES-256-GCM):** Generate a unique random **DEK** per `(objectId, version)`, wrap it with a **KEK** from KMS, and store the wrapped DEK + key ID alongside metadata/file header.
- **Chunked Streaming AEAD:** Encrypt in fixed frames (e.g., 64 KiB) with `AAD = tenantId | objectId | version | chunkIndex` to keep memory bounded, block tampering before serving bytes, and support range reads.
- **Scrubbing & Rotation:** Track plaintext checksums (for client ETag) alongside ciphertext MACs/hashes (for `BackgroundScrubber` and peer sync); rotate KEKs by re-wrapping DEKs without rewriting `.dat` payloads.

---

## Stage 3 — Multi-Tenancy, Identity & RBAC
Prerequisite for selling Vault as a multi-user SaaS or multi-team platform:

- **Namespace Isolation:** Add `tenants` and `buckets`, scoping `objects`, `replicas`, `idempotency_keys`, quotas, and rate limits by `tenant_id`.
- **Auth & Scoped Keys:** Add OIDC/OAuth2 SSO for web login plus hashed, revocable, scoped API keys (`bucket:read`, `bucket:write`, `tenant:admin`, `platform:superadmin`).
- **Audit Trail:** Immutable log of auth, object, key, bucket policy, and admin events (queryable + webhook/SIEM export).

---

## Stage 4 — Dual Dashboards & Settings (Replacing `console.html`)

### 1. Vendor / Super-Admin Dashboard (`/admin` — Your Side)
- **Cluster & Nodes:** Live leader lease/term status, node health (`ACTIVE`/`DEGRADED`/`SUSPECT`), disk usage, hash-ring balance, node drain & rebalance controls.
- **Integrity & Healing:** Background scrubber runs, bit-rot incidents, read-repair history, HMAC quarantine alerts, GC queue metrics.
- **Tenants & Security:** Create/suspend/delete tenants, set quotas/plans, revoke keys, monitor KMS/KEK rotation, TLS expiry, and PITR backup status.
- **Global Platform Settings:** Default durability tiers, GC TTLs (tombstones/failed/superseded), max upload size, global rate limits, feature flags.

### 2. Customer / User Dashboard (`/app` — User Side)
- **Files & Buckets:** Bucket manager, drag-and-drop/chunked uploads, prefix search, checksum inspector, version history + restore, presigned share links.
- **User Settings:** Self-service scoped API/S3 key creation & rotation, CORS rules, IP allowlists, per-bucket durability tier defaults, lifecycle auto-expiry / Object Lock (WORM), and optional BYOK/CMK key config.
- **Usage & Billing:** Real-time storage (GB), request counts, egress bandwidth, quota alert thresholds, plan tier & invoices.

---

## Stage 5 — Commercial S3 Parity, Scaling & Monetization
- **Full S3 Compatibility (`S3CompatibleController`):** AWS **SigV4** signing, **Multipart Upload**, `Range` downloads, `ListObjectsV2` pagination, and standard S3 ETag/XML behavior for `aws-cli`/`boto3`/SDK drop-in use.
- **Storage Efficiency & Scale:** Multi-block chunking for multi-GB objects, optional Reed-Solomon erasure coding for cold tiers, webhooks on object/integrity events, and PostgreSQL table partitioning + read replicas.
- **Product Delivery:** Usage metering hooks (GB-month, requests, egress) for billing, Kubernetes Helm chart / enterprise self-hosted packaging, and one-click GDPR cryptographic erasure (tenant KEK destruction + GC purge).

---

## Summary Roadmap

| Stage | Deliverable |
| :--- | :--- |
| **Pre-Req** | Close **Batches B–F** (`P0` durability/GC/idempotency & `P1` hardening) |
| **Stage 1** | Threat model + fixed Metadata HMAC + KMS + WAL/PITR + TLS/mTLS |
| **Stage 2** | AES-256-GCM envelope encryption at rest in `LocalStorageService` |
| **Stage 3** | Multi-tenancy, buckets, OIDC, scoped keys, quotas & audit log |
| **Stage 4** | Dedicated **Vendor Admin Dashboard** + **Customer User Dashboard** & Settings |
| **Stage 5** | Full S3 (SigV4/Multipart), erasure coding, Helm packaging & billing metering |
