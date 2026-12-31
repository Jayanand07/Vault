# Vault 🛡️
> **The Postgres-Native, S3-Compatible Distributed Object Storage Engine**
>
> **Keywords:** durability · quorum · replication · self-healing

[![Vault CI](https://github.com/Jayanand07/Vault/actions/workflows/ci.yml/badge.svg)](https://github.com/Jayanand07/Vault/actions/workflows/ci.yml)
[![Java](https://img.shields.io/badge/Java-17%20%7C%2021-ED8B00?style=flat&logo=openjdk&logoColor=white)](https://openjdk.org/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.4.13-6DB33F?style=flat&logo=springboot&logoColor=white)](https://spring.io/projects/spring-boot)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-15-4169E1?style=flat&logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![S3 Adapter](https://img.shields.io/badge/S3%20Compatibility-SigV4%20%26%20Multipart%20Verified-FF9900?style=flat&logo=amazons3&logoColor=white)](docs/API_REFERENCE.md)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## 💡 What is Vault?

Modern applications that store files (images, PDFs, machine learning models) usually face two bad options:
1. **Storing in PostgreSQL as `bytea` / BLOBs**: Causes massive database bloat, slow checkpoints, and memory crashes.
2. **Storing in AWS S3 or Google Cloud**: Isolates file metadata in proprietary clouds, making relational SQL `JOIN`s impossible and incurring punishing cloud egress bills.

**Vault solves this by decoupling metadata from binary storage:**
* 🧠 **The Brain (PostgreSQL)**: Manages metadata, versions, SHA-256 checksums, durability tiers, replica placements, and lease-based leader elections with atomic row locks.
* 💪 **The Muscle (Local Disks)**: Heavy binary payloads stream via an 8 KB read buffer into 64 MiB fixed replicated chunks (`object_chunks`) on local disk storage with per-chunk SHA-256 pre-verification on reads.
* 🔌 **The Interface (S3 SigV4 + REST + Web Console)**: Interact via unmodified `aws-cli` and `boto3` on `/s3/{bucket}/{key}` (AWS SigV4, presigned URLs, multipart uploads), the native REST API (`/api/v1/objects`), the **Web Management Console**, or the zero-dependency **Python CLI**.

```sql
-- Join user accounts with their physical files using standard SQL!
SELECT users.username, objects.object_id, objects.size_bytes, objects.checksum_sha256
FROM users
JOIN objects ON users.avatar_id = objects.object_id
WHERE objects.status = 'ACTIVE';
```

---

## 🏗️ Architecture

```mermaid
flowchart TD
    subgraph Clients["Client Layer"]
        WebConsole["Vault S3 Console (Browser UI)"]
        S3SDKs["AWS SDKs (Boto3, AWS CLI, JS SDK)"]
        Microservices["Native REST APIs / Python CLI"]
    end

    subgraph Cluster["Vault Distributed Cluster (Java 17)"]
        Node1["Node 1 (Elected Leader :8081)"]
        Node2["Node 2 (Follower :8082)"]
        Node3["Node 3 (Follower :8083)"]
    end

    subgraph Brain["The Brain (PostgreSQL)"]
        Meta["objects\n(File IDs, versions, checksums)"]
        Replicas["replicas\n(Which node has which replica)"]
        Leases["election_state\n(Heartbeat leases & fencing tokens)"]
    end

    subgraph Muscle["The Muscle (Local NVMe Storage)"]
        Disk1[("Node 1 NVMe Disk\n/data/vault/...")]
        Disk2[("Node 2 NVMe Disk\n/data/vault/...")]
        Disk3[("Node 3 NVMe Disk\n/data/vault/...")]
    end

    Clients -->|S3 / REST / HTTP| Cluster
    Node1 <-->|Heartbeats & Metadata SQL| Brain
    Node2 <-->|Heartbeats & Metadata SQL| Brain
    Node3 <-->|Heartbeats & Metadata SQL| Brain

    Node1 <-->|Replication Push| Node2
    Node1 <-->|Replication Push| Node3

    Node1 <--> Disk1
    Node2 <--> Disk2
    Node3 <--> Disk3
```

---

## ✨ Key Features

1. **AWS SigV4 S3 Endpoint (`/s3/{bucket}/{key}`) & Native REST (`/api/v1/objects`)**: Verified with unmodified `aws-cli` and `boto3` (header & presigned SigV4, `aws-chunked` checksum trailers, Range GET, `ListObjectsV2`, `CopyObject`, bucket ops, and multipart uploads) alongside Vault's native REST API.
2. **Tunable Durability Quorums (Early-Quorum Ack)**: Choose safety vs. speed dynamically via `X-Vault-Durability`:
   - `CRITICAL` ($N=5, W=3, R=2$): Strict quorum (skips `DEGRADED` nodes; requires $\ge 5$ non-degraded nodes for full $N=5$ redundancy — a 3-node cluster with all 3 nodes healthy meets $W=3$ with degraded `3/5` placement, and fewer than 3 non-degraded nodes fails fast with `507`).
   - `STANDARD` ($N=3, W=2, R=1$): Early-quorum durability for application files (Default — returns once $W$ acks arrive without blocking on stragglers).
   - `TEMPORARY` ($N=1, W=1, R=1$): Maximum speed for ephemeral caches & video transcodes.
3. **Pre-Verified Reads & Peer Fallback Self-Healing**: Local and internal reads validate full-file SHA-256 and expected size on the pinned `FileChannel` **before** committing HTTP `200 OK` (corrupt bytes are never served). Missing or corrupt local replicas fall back transparently to healthy peers streamed via temp staging (`Flux<DataBuffer>`) before serving and triggering background repair.
4. **Collision-Free Disk Storage, 5 GiB Chunked Uploads & Quotas**: Objects are stored on disk via `objects/<h0..2>/<h2..4>/<sha256(key)>.v<version>.dat` (legacy single-file) or `.v<version>.c<chunk>.dat` (multi-chunk, `ObjectKey`, with `fsync` before atomic rename — recreate dev volumes if upgrading from an older version). Raw binary `PUT` bodies stream into 64 MiB chunks (`vault.storage.chunk-size-bytes`) up to `vault.storage.max-object-size-bytes` (**5 GiB** default; HTTP `413`). Disk headroom (`vault.storage.min-free-disk-bytes`, 256 MiB default on leader and replicas), per-key in-flight cap (`vault.storage.max-per-key-bytes`, 10 GiB default), and PostgreSQL per-credential quota (`vault.storage.max-per-credential-bytes`, 20 GiB default in `credential_usage`) reject excess writes with HTTP `507`. Multipart form bodies are rejected with `415`.
5. **Interactive Web Console & Object Health Inspector**: Manage files via the console (`website/console.html` / `/console.html`), inspect replica placements, and copy REST examples.
6. **PostgreSQL-Coordinated Leader Lease & Fencing**: Uses PostgreSQL atomic row locks with 5-second leases and monotonic election terms.

---

## 🚀 Quick Start (60 Seconds)

### Option A: 3-Node Cluster (Docker Compose)
```bash
# 1. Configure secrets before starting (no default secrets outside dev profile)
cp secrets/db_password.txt.example secrets/db_password.txt
cp .env.example .env
# Edit secrets/db_password.txt and .env with strong random values (openssl rand -hex 32)
# See docs/SECRETS_REMEDIATION.md for credential rotation and hygiene guidance.

# 2. Start 3 Vault nodes + PostgreSQL (bound to 127.0.0.1:5432) + Prometheus + Grafana
docker compose up -d --build

# 3. Issue an S3 credential pair (admin key), then use unmodified AWS CLI / Boto3
export VAULT_API_KEY="<your-admin-vault-api-key>"
curl -s -X POST "http://localhost:8081/api/v1/admin/s3-credentials" \
  -H "X-API-Key: $VAULT_API_KEY" -H "Content-Type: application/json" \
  -d '{"name":"quickstart","scopes":["read","write"]}'

aws --endpoint-url http://localhost:8081/s3 s3 mb s3://quickstart
aws --endpoint-url http://localhost:8081/s3 s3 cp ./README.md s3://quickstart/README.md

# 4. Open the Web Management Console in your browser
# URL: http://localhost:8081/console.html
```

### Option B: Local Standalone Node (Explicit `dev` Profile Only, No Docker Required)
> **Warning:** `ProductionSafetyCheck` refuses to start Vault with missing or exposed default credentials (`changeme`, `vault_secret`, `vault-dev-key`, `test-key`) unless `SPRING_PROFILES_ACTIVE=dev` is explicitly activated for local-only development.

```powershell
# Windows PowerShell (activates dev profile automatically)
.\scripts\run-local.ps1 -Mode single
```
```bash
# Linux / macOS
./scripts/run-local.sh single
```

### Option C: Dedicated Host SSD (`docker-compose.single-ssd.yml`) & Client HA mTLS (`docker-compose.ha-mtls.yml`)
- **Single-Host SSD (e.g., 1.5 TB NVMe/SSD):** Set `VAULT_SSD_DATA_DIR` and `VAULT_ENCRYPTION_MASTER_KEY` in `.env`, create `secrets/db_password.txt` and `secrets/alertmanager_webhook_url.txt`, and run `docker compose -f docker-compose.single-ssd.yml up -d`. All three nodes and PostgreSQL share **one physical disk** (~0.5 TB usable at N=3; protects against container crashes and bit-rot, **not** SSD failure). Schedule nightly off-disk backups with `scripts/backup_vault.sh` and test restores with `scripts/restore_vault.sh`.
- **Self-Hosted HA + Internal mTLS:** Run `scripts/gen_internal_mtls_certs.sh <tls-dir>` (generates node PKCS12 keystores plus Prometheus mTLS PEM client cert/key), set `VAULT_TLS_DIR` + keystore/truststore passwords + `VAULT_ENCRYPTION_MASTER_KEY` in `.env`, create `secrets/alertmanager_webhook_url.txt`, and run `docker compose -f docker-compose.ha-mtls.yml up -d`. Prometheus scrapes `:8090` over HTTPS mTLS via `prometheus-mtls.yml` and routes alerts through Alertmanager (`prom/alertmanager:v0.29.0`).

### 5. Bundled React Web App (`/app`), Customer-Managed Keys & Tauri Desktop Sync (`desktop/`)
- **Web App (`/app` inside Docker image, source in `web/`):** React 18 + Vite 6 + Tailwind v3 multi-user workspace served from `/app/` (`AuthGate` email/password login for Supabase/OIDC + Operator API Key tab, `sessionStorage` only; bucket-first Drive workspace with uploads, escaped search, versions & Trash restore, WORM/legal hold, expiring/password share links; `#/admin` Ops Console). Set `VAULT_CSP_CONNECT_SRC` to your external auth origin when using browser OIDC/Supabase login.
- **Tauri v2 Desktop Offline Sync (`desktop/`):** Cross-platform desktop app (`ubuntu-22.04`, `windows-latest`, `macos-latest` builds verified in CI) powered by `desktop/sync-core` (Rust + bundled SQLite outbox + `ureq` HTTP sync worker with `X-Idempotency-Key` retries, `307` leader redirect handling, SHA-256 download verification, selective folder sync, and `.conflict-<seq>.` backup preservation).
- **KMS / Signed Webhooks:** Set `VAULT_ENCRYPTION_PROVIDER=vault-transit` (+ `VAULT_KMS_*`) to encrypt per-tenant data using `tenants.kms_key_alias` backed by HashiCorp Vault Transit (verified in CI against `hashicorp/vault:1.18`), and configure `/api/v1/admin/webhooks` for transactional, leader-only, HMAC-SHA256 signed event delivery.

---

## 💻 4 Ways to Interact with Vault

### 1. Web Management Console
Open `http://localhost:8080/console.html` (or `website/console.html`).
* **Live Cluster Telemetry**: Monitor active nodes, leader state, and term counters.
* **Drag-and-Drop S3 Explorer**: Upload files, select durability tiers, and preview images/PDFs.
* **🔬 Object Health Inspector**: Inspect SHA-256 hashes, physical replica locations, and bit-rot status.
* **Code Generator**: Instant copyable AWS CLI, Boto3, and cURL snippets.

### 2. Python CLI (`scripts/vault_cli.py`)
```bash
# Check cluster status
python scripts/vault_cli.py cluster

# Upload file with STANDARD quorum
python scripts/vault_cli.py put ./document.pdf --tier STANDARD

# Inspect health, replicas, and SHA-256 integrity
python scripts/vault_cli.py inspect document.pdf

# List stored objects
python scripts/vault_cli.py list

# Download file
python scripts/vault_cli.py get document.pdf -o ./downloaded.pdf
```

### 3. S3-Compatible API (`aws-cli` / `boto3` via SigV4)
`/s3/{bucket}/{key}` supports path-style Amazon S3 requests authenticated with AWS Signature V4 (header and presigned URLs), streaming checksums, `Range` reads, `ListObjectsV2`, and Multipart Uploads:
```bash
export AWS_ACCESS_KEY_ID="<issued-access-key>"
export AWS_SECRET_ACCESS_KEY="<issued-secret-key>"
export AWS_DEFAULT_REGION="us-east-1"

aws --endpoint-url http://localhost:8081/s3 s3 mb s3://finance
aws --endpoint-url http://localhost:8081/s3 s3 cp report.pdf s3://finance/report.pdf
aws --endpoint-url http://localhost:8081/s3 s3 cp s3://finance/report.pdf download.pdf
```

### 4. Native REST API (cURL)
```bash
export VAULT_API_KEY="<your-vault-api-key>"

# Upload raw binary payload (slash keys supported via ?key=... or unencoded path)
curl -X PUT -L "http://localhost:8081/api/v1/objects?key=reports/my-file.txt" \
  -H "X-API-Key: $VAULT_API_KEY" \
  -H "X-Vault-Durability: STANDARD" \
  -H "Content-Type: application/octet-stream" \
  --data-binary @my-file.txt

# Download
curl -H "X-API-Key: $VAULT_API_KEY" "http://localhost:8081/api/v1/objects?key=reports/my-file.txt" -o my-file.txt
```

---

## 🧪 Testing, Benchmarks & Chaos Engineering

| Tool | Command | Description |
| :--- | :--- | :--- |
| **Maven Unit & Integration** | `mvn -B test` | Runs unit/MVC/H2 regression suites plus `VaultPostgresIntegrationTest`, `PostgresSchemaMigrationIntegrationTest` (PG15 + Flyway `V1..V20`), and `VaultTransitLiveContainerTest` (real `hashicorp/vault:1.18` Transit KMS in CI). |
| **Monitoring & Backup Check** | `bash scripts/verify_monitoring_and_backup.sh` | Verifies backup->delete->restore SHA-256 round-trip, Prometheus health metrics on `:8090`, and live Alertmanager `VaultNodeDown` webhook delivery. |
| **3-Node Compose Smoke** | `bash scripts/smoke_compose.sh` | Boots 3 Vault nodes + PostgreSQL 15 via Docker Compose and verifies PUT, idempotency replay, GET, `/inspect`, container disk bit-rot fallback, and DELETE -> 404. |
| **Benchmark Suite** | `python scripts/benchmark.py -c 4 -n 100 -s 64` | Measures throughput (ops/sec, MB/s) and latency percentiles (p50, p95, p99). |
| **Chaos Harness** | `python scripts/chaos_test.py` | Injects 1-bit corruption on disk and asserts transparent read-repair. |
| **S3 SDK & CLI Verifier**| `python scripts/verify_s3_compat.py` | End-to-end 3-node verification using unmodified `boto3` (header & presigned SigV4, `aws-chunked` checksums, `Range`, `CopyObject`, `ListObjectsV2`, 100 MB multipart, 20 concurrent single-credential PUTs) and `aws` CLI. |
| **1 GiB Chunking Verifier**| `python scripts/verify_chunking_compose.py` | Streams 128 MiB and 1 GiB (16 × 64 MiB chunks) objects while asserting peak JVM heap < 384 MiB, cross-chunk Range `206`, chunk bit-rot repair, multi-chunk multipart, and leader `SIGKILL` idempotent retry. |
| **Disaster Recovery** | `python scripts/vault_dr_audit.py` | Scans disk directories, audits integrity against PostgreSQL, and identifies orphans. |

---

## 📊 Observability (Prometheus & Grafana)

Vault exports real-time Micrometer metrics into Prometheus and Grafana:
* **Grafana Dashboard**: `http://localhost:3000` (Password configured via `GF_SECURITY_ADMIN_PASSWORD` in `.env`)
* **Prometheus Targets**: `http://localhost:9090`
* **Metrics Tracked**: Read/Write throughput, replication failures, PostgreSQL-coordinated leader lease events, and JVM heap utilization.
* **Health Endpoint Details**: `/actuator/health` restricts detailed topology fields via `management.endpoint.health.show-details=when_authorized` outside the `dev` profile.

---

## 🗂️ Repository Structure

```text
vault/
├── .github/workflows/ci.yml    # Automated build, unit/Testcontainers suites & Compose smoke test
├── vault-common/               # Shared domain models, exceptions, checksum & ObjectKey utilities
├── vault-node/                 # Spring Boot storage node (REST, /s3 adapter, Flyway, PostgreSQL lease)
├── docs/                       # Architecture, protocol, API, benchmarks & security runbooks
├── grafana/                    # Pre-provisioned Grafana datasources & Vault dashboard
├── scripts/                    # Smoke test, chaos, benchmark, DR audit & Python CLI tooling
├── secrets/                    # Secret templates (real runtime secrets gitignored)
├── website/                    # Static landing page, docs & Web Management Console assets
├── web/                        # React 18 + Vite 6 + Tailwind v3 unified web app (#/app + #/admin)
├── desktop/                    # Tauri v2 desktop shell + Rust sync-core (SQLite outbox & conflict copies)
├── prometheus/                 # Alert rules (alerts.yml) & Alertmanager config (alertmanager.yml)
├── prometheus-mtls.yml         # HTTPS + mTLS scrape config for docker-compose.ha-mtls.yml
├── docker-compose.yml          # 3-node cluster + PostgreSQL 15 + Prometheus + Alertmanager + Grafana
├── docker-compose.single-ssd.yml # Single-host SSD bind-mount profile (single-disk durability warning)
├── docker-compose.ha-mtls.yml  # Self-hosted 3-node HA profile (internal mTLS + mTLS Prometheus + encryption)
├── Dockerfile                  # Multi-stage build (web-builder + Java 17 image serving /app)
└── prometheus.yml              # Scrape configuration and rule_files for cluster telemetry
```

---

## 📚 Complete Documentation Suite

| Document | Description |
| :--- | :--- |
| [**VAULT_EXPLAINER.md**](docs/VAULT_EXPLAINER.md) | High-level conceptual guide: What Vault does, how it works, and request lifecycles. |
| [**ARCHITECTURE.md**](docs/ARCHITECTURE.md) | System components, consensus mechanics, consistent hash ring, and memory profile. |
| [**FAILURE_RECOVERY.md**](docs/FAILURE_RECOVERY.md) | Deep dive into all 6 failure modes (node crashes, SPOF analysis, bit-rot, and network partitions). |
| [**REPLICATION_PROTOCOL.md**](docs/REPLICATION_PROTOCOL.md) | Quorum math ($N, W, R$), the 6-stage write pipeline, and soft-delete tombstone protocols. |
| [**API_REFERENCE.md**](docs/API_REFERENCE.md) | Full S3 compatibility matrix (supported vs. planned) and native REST endpoints. |
| [**BENCHMARKS.md**](docs/BENCHMARKS.md) | Empirical throughput/latency analysis and comparison against MinIO and PostgreSQL `bytea`. |
| [**DEMO_SCRIPT.md**](docs/DEMO_SCRIPT.md) | 5-minute capstone presentation walkthrough and viva defense cheat sheet (top 5 tough questions). |
| [**consistency-model.md**](docs/consistency-model.md) | Consistency semantics, read/write quorum guarantees, and leader-fencing invariants. |
| [**SECRETS_REMEDIATION.md**](docs/SECRETS_REMEDIATION.md) | Secret rotation, credential hygiene, and Git history cleanup procedure. |
| [**MTLS_PLAN.md**](docs/MTLS_PLAN.md) | Planned internal node-to-node mTLS migration guide for port `8090`. |
| [**RUNBOOK.md**](docs/RUNBOOK.md) | Operational alert triage, backup/restore, rolling upgrades (`V1..V19`), and capacity baseline. |
| [**SECURITY.md**](SECURITY.md) | Vulnerability reporting policy and deployment security checklist. |
| [**SECURITY_THREATS_AND_MITIGATIONS.md**](docs/SECURITY_THREATS_AND_MITIGATIONS.md) | Threat model and recommended safeguards for metadata and storage boundaries. |
| [**PROJECT_STATUS.md**](docs/PROJECT_STATUS.md) | Concise inventory of implemented features (`V1`–`V19`) and PR/batch readiness status. |
| [**FUTURE_SCOPE.md**](docs/FUTURE_SCOPE.md) | Remaining security, encryption-at-rest, multi-tenancy, and scale-out roadmap. |

---

## 👥 Contributors
Jay Anand · Gaurav Nayyar · Anshuman Raj · Yashraj Yadav · Aradhya Bhardwaj · Kushagra Agarwal

---

## 📄 License
Vault is distributed under the [MIT License](LICENSE).
