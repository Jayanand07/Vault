# Vault — Future Scope Roadmap

> **Scope:** Planned security, storage, UI, and commercial upgrades beyond [`PROJECT_STATUS.md`](PROJECT_STATUS.md).  
> **Note:** Phase 1 S3 parity (SigV4, Multipart, Range, `ListObjectsV2`, `V11`–`V13`), Phase 2 5 GiB chunking (`V14`), per-credential quotas (`V15`), hashed/revocable API keys (`V10`), and the rebuilt XSS-free ops console (`website/console.html`) are already implemented on `main`. The items below remain unimplemented.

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

## Stage 3 — Multi-Tenancy, Bucket ACLs & SSO
Prerequisite for selling Vault as a multi-user SaaS or multi-team platform (note: hashed/revocable scoped API keys `V10` and encrypted S3 credentials `V11` are already shipped):

- **Namespace & Bucket Isolation:** Enforce tenant/bucket ACLs so `objects`, `replicas`, `idempotency_keys`, quotas, and rate limits isolate tenants beyond `owner_credential_id` quota accounting.
- **Enterprise Auth:** Add OIDC/OAuth2 SSO for web login and fine-grained bucket policies (`bucket:read`, `bucket:write`, `tenant:admin`, `platform:superadmin`).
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

## Stage 5 — Horizontal Scale, Storage Efficiency & Packaging
- **Storage Efficiency & Multi-Leader Scale:** Multi-leader placement groups (replacing the single `election_state(id=1)` mutex), sharded quota counters, optional Reed-Solomon erasure coding (`RS(8,4)`) for cold tiers, segment packing for 100M+ small objects, webhooks on object/integrity events, and PostgreSQL table partitioning + read replicas.
- **Streaming & Platform Upgrades:** `/internal/verify-digest` + `FileChannel` seeks, distributed gateway rate limiting, Spring Boot 3.3+/3.4+ upgrade.
- **Product Delivery:** Usage metering hooks (GB-month, requests, egress) for billing, Kubernetes Helm chart / enterprise self-hosted packaging, and one-click GDPR cryptographic erasure (tenant KEK destruction + GC purge).

---

## Summary Roadmap

| Stage | Deliverable |
| :--- | :--- |
| **Stage 1** | KMS, `replicas`/audit HMAC, WAL/PITR, TLS/mTLS (`docs/MTLS_PLAN.md`) |
| **Stage 2** | AES-256-GCM envelope encryption at rest in `LocalStorageService` |
| **Stage 3** | Multi-tenancy, bucket ACLs, OIDC SSO & immutable audit log |
| **Stage 4** | Dedicated **Vendor Admin Dashboard** + **Customer User Dashboard** & Settings |
| **Stage 5** | Multi-leader placement groups, erasure coding, Helm packaging & billing metering |
