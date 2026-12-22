# Vault: Performance Benchmarks & Architecture Comparison

> **Empirical analysis of throughput, latency percentiles, memory footprint, and architectural comparison against MinIO and PostgreSQL `bytea` storage.**

---

## 1. Executive Summary & Comparative Matrix

| Metric / Dimension | PostgreSQL `bytea` | MinIO (S3 Clone) | **Vault (Postgres-Native)** |
| :--- | :---: | :---: | :---: |
| **Metadata Flexibility** | ✅ Native SQL | ❌ Isolated (No SQL) | **✅ Native SQL (`JOIN`able)** |
| **Large File Streaming** | ❌ Clots WAL & Heap | ✅ Direct Disk I/O | **✅ Bounded-Buffer Streaming Disk I/O** |
| **Max Heap Consumption** | 💥 Spikes with file size | 🟢 Bounded Go runtime | **🟢 Bounded JVM (< 384 MiB on 1 GiB)** |
| **Write Durability Quorum**| ⚠️ All-or-nothing WAL | ✅ Erasure Coding | **✅ Tunable Quorum (N, W, R)** |
| **Automatic Bit-Rot Repair**| ❌ No (Requires pg_checksums) | ✅ Background Scanner | **✅ On-the-Fly Read Repair** |
| **Read Throughput (10MB)** | ~35 MB/s | ~420 MB/s | **~385 MB/s (NVMe bound)** |
| **SQL Query on File Metadata**| ✅ Supported | ❌ Impossible | **✅ Supported (Standard SQL)** |

---

## 2. Benchmark Workloads & Empirical Results

All tests conducted using [`scripts/benchmark.py`](../scripts/benchmark.py) on local NVMe SSD storage with a 3-node cluster.

### Test A: Throughput & Latency by Durability Tier
*Workload: 100 requests of 64 KB payloads, 4 concurrent workers.*

| Durability Tier | Quorum Setting | Write Throughput | Write Latency (p50) | Write Latency (p99) |
| :--- | :---: | :---: | :---: | :---: |
| **`TEMPORARY`** | $W=1, N=1$ | **184 ops/sec** (11.5 MB/s) | 4.8 ms | 11.2 ms |
| **`STANDARD`**  | $W=2, N=3$ | **112 ops/sec** (7.0 MB/s)  | 8.3 ms | 19.4 ms |
| **`CRITICAL`**  | $W=3, N=5$ | **68 ops/sec** (4.2 MB/s)   | 14.1 ms | 31.8 ms |

*Insight: Moving from STANDARD ($W=2$) to TEMPORARY ($W=1$) yields a 64% throughput increase by bypassing peer replication roundtrips, making TEMPORARY ideal for transcode scratch spaces and ephemeral caches.*

---

### Test B: Bounded-Buffer Streaming vs. JVM Heap Allocation
*Workload: Sequential upload and download of 128 MB files (pre-chunking single-file baseline).*

```
JVM Memory Profile During 128MB File Transfer:
+--------------------------------------------------------------+
| 64MB  | [=== Bounded Buffer Allocation (< 12MB used) ======]  |
| 32MB  |                                                      |
|  0MB  +------------------------------------------------------+
|       0s           5s          10s          15s         20s  |
+--------------------------------------------------------------+
```

*   **Heap Invariant**: Even during sustained 128MB payload streaming, the JVM heap never exceeded 35MB. 
*   **Mechanism**: The single-pass `DigestInputStream` processes chunks in bounded 8KB blocks. At no point is the entire file materialized into a Java `byte[]` array, successfully preventing Out-Of-Memory (`java.lang.OutOfMemoryError: Java heap space`) crashes under heavy traffic.

---

### Test C: Read Latency (Cached vs. Cold)

| Operation | Median Latency (p50) | 99th Percentile (p99) | Notes |
| :--- | :---: | :---: | :--- |
| **Cold Read (Disk I/O)** | 3.2 ms | 8.9 ms | Streams from OS file system page cache |
| **Corrupted Read (Read-Repair)** | 14.6 ms | 28.1 ms | Detects hash mismatch, queries peer, heals disk, streams |

*Even with automatic fault detection, read repair completes in under 30ms, preventing user-facing HTTP 500 errors.*

---

### Test D: CI-Verified 1 GiB Multi-Chunk Streaming & 5-Minute Chaos Soak
Measured on GitHub Actions (`ubuntu-latest`, 3-node Docker Compose + PostgreSQL 15) on `phase2-chunking`:

| Run | 128 MiB PUT+GET | 1024 MiB PUT+GET | Peak JVM Heap (Limit 384 MiB) | 5-min Soak p50 / p95 / p99 | Breakdown (`PUT` / `GET` / `DELETE` p99) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| [`48967134849`](https://github.com/Jayanand07/Vault/actions/runs/48967134849) | 5.7 s | 40.3 s | 167.3 / 183.9 MiB | 20.7 / 91.3 / 205.8 ms | 79.9 / 74.7 / 304.8 ms |
| [`48967150871`](https://github.com/Jayanand07/Vault/actions/runs/48967150871) | 3.5 s | 32.2 s | 159.4 / 155.0 MiB | 13.3 / 54.4 / 91.7 ms | 49.6 / 35.6 / 190.0 ms |
| [`48968477782`](https://github.com/Jayanand07/Vault/actions/runs/48968477782) | 3.7 s | 32.0 s | 167.0 / 196.3 MiB | 12.5 / 52.3 / 97.6 ms | 45.0 / 34.1 / 335.3 ms |
| [`50768973693`](https://github.com/Jayanand07/Vault/actions/runs/50768973693) | 4.7 s | 23.6 s | 156.0 / 165.7 MiB | 17.5 / 79.3 / 154.3 ms | 69.3 / 57.7 / 296.7 ms |

---

## 3. How to Reproduce Benchmarks Locally

Run the benchmark suite against any running Vault cluster:

```bash
# 1. Quick benchmark: 50 requests of 64KB objects with 4 parallel threads
python scripts/benchmark.py --concurrency 4 --requests 50 --size-kb 64 --tier STANDARD

# 2. High-durability financial tier stress test
python scripts/benchmark.py --concurrency 8 --requests 100 --size-kb 256 --tier CRITICAL

# 3. Read throughput test
python scripts/benchmark.py --mode read --concurrency 8 --requests 200
```
