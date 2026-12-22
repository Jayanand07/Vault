#!/usr/bin/env python3
"""
Compose CI verification for Phase 2 Chunking:
1. Starts the 3-node Compose cluster + PG15 (unless --skip-compose).
2. Streams a 1 GiB (16 x 64 MiB chunks) object to the elected leader with a 64 KiB loop
   and verifies PostgreSQL object_chunks/object_chunk_replicas metadata + full-stream SHA-256 download.
3. Verifies JVM heap stays bounded (< 384 MiB) during and immediately after the 1 GiB upload/download.
4. Verifies cross-chunk S3 Range 206 read across the 64 MiB boundary (bytes 67108800-67108927).
5. Corrupts one chunk (c0) inside the leader container, reads cleanly via transparent peer fallback,
   and triggers repair.
6. Verifies multi-chunk S3 Multipart Upload (66 MiB part 1 + 6 MiB part 2 = 3 chunks, metadata-only commit).
7. Verifies crash window: SIGKILL leader mid-multi-chunk PUT with X-Idempotency-Key -> zero partial ACTIVE
   version, elect new leader, retry with same key -> strictly 1 ACTIVE version + 201 replay.
"""

import argparse
import hashlib
import http.client
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import boto3
from botocore.config import Config


PORT_MAP = {
    "vault-node-1:8080": (8081, "vault-node-1"),
    "vault-node-2:8080": (8082, "vault-node-2"),
    "vault-node-3:8080": (8083, "vault-node-3"),
}
GIB_BYTES = 1024 * 1024 * 1024
CHUNK_SIZE = 64 * 1024 * 1024
STREAM_BUF = 64 * 1024
MAX_HEAP_BYTES = 384 * 1024 * 1024


def run_cmd(args, cwd, env=None, check=True):
    return subprocess.run(args, cwd=cwd, env=env, text=True, capture_output=True, check=check)


def http_json(url, method="GET", headers=None, body=None, timeout=15):
    req = urllib.request.Request(url, method=method, data=body, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, dict(resp.headers), json.loads(raw.decode("utf-8")) if raw else None
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", errors="replace")
    except Exception:
        return 0, {}, None


def wait_for_leader(api_key, min_active=3, timeout_s=120, exclude_container=None):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        for port in (8081, 8082, 8083):
            st, _, data = http_json(
                f"http://127.0.0.1:{port}/api/v1/cluster/status",
                headers={"X-API-Key": api_key},
                timeout=3,
            )
            if st == 200 and isinstance(data, dict):
                leader_addr = data.get("leaderAddress")
                if (
                    data.get("activeNodeCount", 0) >= min_active
                    and leader_addr in PORT_MAP
                    and PORT_MAP[leader_addr][1] != exclude_container
                ):
                    lp, lc = PORT_MAP[leader_addr]
                    lst, _, ldata = http_json(
                        f"http://127.0.0.1:{lp}/api/v1/cluster/status",
                        headers={"X-API-Key": api_key},
                        timeout=3,
                    )
                    if (
                        lst == 200
                        and isinstance(ldata, dict)
                        and ldata.get("leaderAddress") == leader_addr
                        and any(
                            n.get("address") == leader_addr and n.get("isLeader")
                            for n in ldata.get("nodes", [])
                        )
                    ):
                        return lp, lc
        time.sleep(2)
    raise RuntimeError(f"Could not find active leader (min_active={min_active}) within {timeout_s}s")


def get_heap_used_bytes(container: str):
    res = subprocess.run(
        [
            "docker", "exec", container,
            "wget", "-qO-", "http://127.0.0.1:8090/actuator/metrics/jvm.memory.used?tag=area:heap",
        ],
        capture_output=True,
        text=True,
        timeout=5,
        check=True,
    )
    data = json.loads(res.stdout)
    return int(data["measurements"][0]["value"])


class HeapMonitor:
    """Continuously samples JVM heap usage via the internal-only metrics port (8090)."""

    def __init__(self, container: str, interval_s: float = 0.25):
        self.container = container
        self.interval_s = interval_s
        self.samples = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        try:
            self.samples.append(get_heap_used_bytes(self.container))
        except Exception:
            pass
        self._thread.start()
        return self

    def _run(self):
        while not self._stop.wait(self.interval_s):
            try:
                self.samples.append(get_heap_used_bytes(self.container))
            except Exception:
                pass

    def stop_peak(self) -> int:
        self._stop.set()
        self._thread.join(timeout=2)
        try:
            self.samples.append(get_heap_used_bytes(self.container))
        except Exception:
            pass
        if not self.samples:
            raise RuntimeError("Failed to record any JVM heap samples")
        return max(self.samples)


def psql_scalar(repo_root, sql):
    res = run_cmd(
        ["docker", "exec", "vault-postgres", "psql", "-U", "vault", "-d", "vault", "-t", "-A", "-c", sql],
        cwd=repo_root,
    )
    return res.stdout.strip()


def read_compose_env(repo_root: Path):
    env = os.environ.copy()
    dotenv_vals = {}
    dotenv = repo_root / ".env"
    if dotenv.is_file():
        for line in dotenv.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                dotenv_vals[k.strip()] = v.strip()
    for var in (
        "VAULT_NODE_SECRET",
        "VAULT_API_KEYS",
        "VAULT_METADATA_HMAC_KEY",
        "VAULT_S3_MASTER_KEY",
        "GF_SECURITY_ADMIN_PASSWORD",
    ):
        val = env.get(var) or dotenv_vals.get(var, "")
        if not val:
            raise RuntimeError(f"Missing required secret {var}")
        env[var] = val
    api_key = env["VAULT_API_KEYS"].split(",")[0].strip()
    return env, api_key


class _PatternReader:
    def __init__(self, total_bytes, block):
        self.total_bytes = total_bytes
        self.pos = 0
        self.block = block
        self.closed = False

    def __len__(self):
        return self.total_bytes

    def readable(self):
        return True

    def seekable(self):
        return True

    def writable(self):
        return False

    def tell(self):
        return self.pos

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_SET:
            target = offset
        elif whence == os.SEEK_CUR:
            target = self.pos + offset
        elif whence == os.SEEK_END:
            target = self.total_bytes + offset
        else:
            raise ValueError(f"Unsupported whence={whence}")
        self.pos = max(0, min(self.total_bytes, target))
        return self.pos

    def read(self, size=-1):
        remaining = self.total_bytes - self.pos
        if remaining <= 0:
            return b""
        n = remaining if size is None or size < 0 else min(size, remaining)
        out = bytearray()
        block_len = len(self.block)
        cur = self.pos
        while len(out) < n:
            idx = cur % block_len
            take = min(block_len - idx, n - len(out))
            out.extend(self.block[idx:idx + take])
            cur += take
        self.pos += n
        return bytes(out)

    def flush(self):
        pass

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False


def run_suite(repo_root: Path, api_key: str):
    leader_port, leader_container = wait_for_leader(api_key, min_active=3, timeout_s=120)
    pattern = (b"VaultPhase2ChunkedStreamBlock-0123456789ABCDEF-" * 1500)[:STREAM_BUF]
    assert len(pattern) == STREAM_BUF

    # 1. Stream 128 MiB baseline vs 1 GiB (8x payload) while continuously monitoring peak JVM heap
    def stream_put_and_get(obj_key: str, total_bytes: int, track_boundary: bool = False):
        monitor = HeapMonitor(leader_container, interval_s=0.25).start()
        put_hash = hashlib.sha256()
        t0 = time.time()
        conn = http.client.HTTPConnection("127.0.0.1", leader_port, timeout=600)
        conn.putrequest("PUT", f"/api/v1/objects?key={urllib.parse.quote(obj_key, safe='')}")
        conn.putheader("X-API-Key", api_key)
        conn.putheader("Content-Type", "application/octet-stream")
        conn.putheader("Content-Length", str(total_bytes))
        conn.endheaders()

        sent = 0
        while sent < total_bytes:
            to_send = min(STREAM_BUF, total_bytes - sent)
            chunk = pattern if to_send == STREAM_BUF else pattern[:to_send]
            put_hash.update(chunk)
            conn.send(chunk)
            sent += to_send

        resp = conn.getresponse()
        resp_body = resp.read().decode("utf-8", errors="replace")
        conn.close()
        assert resp.status == 201, f"PUT ({total_bytes}B) failed ({resp.status}): {resp_body}"
        expected_sha = put_hash.hexdigest()
        meta_resp = json.loads(resp_body)
        assert meta_resp["checksum"] == expected_sha
        assert int(meta_resp["size"]) == total_bytes

        dl_conn = http.client.HTTPConnection("127.0.0.1", leader_port, timeout=600)
        dl_conn.request("GET", f"/api/v1/objects?key={urllib.parse.quote(obj_key, safe='')}", headers={"X-API-Key": api_key})
        dl_resp = dl_conn.getresponse()
        assert dl_resp.status == 200
        get_hash = hashlib.sha256()
        received = 0
        boundary_slice = b""
        boundary_start = CHUNK_SIZE - 64
        boundary_end = CHUNK_SIZE + 64
        while True:
            buf = dl_resp.read(STREAM_BUF)
            if not buf:
                break
            if track_boundary:
                block_start = received
                block_end = received + len(buf)
                if block_end > boundary_start and block_start < boundary_end:
                    s_off = max(0, boundary_start - block_start)
                    e_off = min(len(buf), boundary_end - block_start)
                    boundary_slice += buf[s_off:e_off]
            get_hash.update(buf)
            received += len(buf)
        dl_conn.close()
        peak_heap = monitor.stop_peak()
        assert received == total_bytes
        assert get_hash.hexdigest() == expected_sha
        print(
            f"[Chunk-CI] Streamed {total_bytes // (1024 * 1024)} MiB PUT+GET in {time.time() - t0:.1f}s; "
            f"sampled peak JVM heap={peak_heap / (1024 * 1024):.1f} MiB (limit={MAX_HEAP_BYTES // (1024 * 1024)} MiB)"
        )
        assert peak_heap < MAX_HEAP_BYTES, f"Peak heap exceeded {MAX_HEAP_BYTES} bound: {peak_heap}"
        return peak_heap, boundary_slice

    baseline_peak, _ = stream_put_and_get(f"ci-chunk/baseline-128m-{secrets.token_hex(4)}.bin", 128 * 1024 * 1024, False)

    object_id = f"ci-chunk/gib-{secrets.token_hex(4)}.bin"
    gib_peak, boundary_slice = stream_put_and_get(object_id, GIB_BYTES, True)
    # Peak heap must stay O(1) — definitely less than 2x baseline + 64 MiB buffer margin (must not grow 8x with 8x object size)
    assert gib_peak < (baseline_peak * 2 + 64 * 1024 * 1024), (
        f"Peak heap scaled disproportionately with object size: 128M={baseline_peak}, 1G={gib_peak}"
    )

    chunk_count = int(psql_scalar(repo_root, f"SELECT chunk_count FROM objects WHERE object_id='{object_id}' AND status='ACTIVE'"))
    chunk_rows = int(psql_scalar(repo_root, f"SELECT COUNT(*) FROM object_chunks WHERE object_id='{object_id}'"))
    replica_rows = int(psql_scalar(repo_root, f"SELECT COUNT(*) FROM object_chunk_replicas WHERE object_id='{object_id}' AND status='HEALTHY'"))
    assert chunk_count == 16 and chunk_rows == 16, f"Expected 16 chunks, got chunk_count={chunk_count}, rows={chunk_rows}"
    assert replica_rows >= 32, f"Expected >= 32 healthy chunk replicas, got {replica_rows}"

    boundary_start = CHUNK_SIZE - 64
    boundary_end = CHUNK_SIZE + 64

    # 2. Cross-chunk S3 Range 206 + bit-rot fallback + Multi-Chunk Multipart (> 64 MiB part)
    print("[Chunk-CI] Verifying S3 cross-chunk Range 206, chunk bit-rot repair, and multi-chunk Multipart...")
    status, _, s3_cred = http_json(
        f"http://127.0.0.1:{leader_port}/api/v1/admin/s3-credentials",
        method="POST",
        headers={"X-API-Key": api_key, "Content-Type": "application/json"},
        body=json.dumps({"name": f"chunk-ci-{secrets.token_hex(3)}", "scopes": ["read", "write"]}).encode("utf-8"),
    )
    assert status == 201
    s3 = boto3.client(
        "s3",
        endpoint_url=f"http://127.0.0.1:{leader_port}/s3",
        aws_access_key_id=s3_cred["accessKeyId"],
        aws_secret_access_key=s3_cred["secretAccessKey"],
        region_name="us-east-1",
        config=Config(signature_version="s3v4", s3={"addressing_style": "path"}, read_timeout=300, connect_timeout=10),
    )
    bucket = f"chunk-ci-{secrets.token_hex(3)}"
    s3.create_bucket(Bucket=bucket)

    s3_key = "stream-70m.bin"
    big70 = 70 * 1024 * 1024
    s3.upload_fileobj(
        Fileobj=_PatternReader(big70, pattern),
        Bucket=bucket,
        Key=s3_key,
        Config=boto3.s3.transfer.TransferConfig(multipart_threshold=128 * 1024 * 1024),
    )
    range_obj = s3.get_object(Bucket=bucket, Key=s3_key, Range=f"bytes={boundary_start}-{boundary_end - 1}")
    assert range_obj["ResponseMetadata"]["HTTPStatusCode"] == 206
    got_slice = range_obj["Body"].read()
    assert len(got_slice) == 128 and got_slice == boundary_slice

    # Bit-rot c0 on leader container and confirm healed Range read
    key_hash = hashlib.sha256(f"{bucket}/{s3_key}".encode("utf-8")).hexdigest()
    c0_path = f"/data/vault/objects/{key_hash[:2]}/{key_hash[2:4]}/{key_hash}.v1.c0.dat"
    run_cmd(
        ["docker", "exec", leader_container, "sh", "-c", f"printf '\\xff' | dd of={c0_path} bs=1 seek=100 count=1 conv=notrunc"],
        cwd=repo_root,
    )
    healed = s3.get_object(Bucket=bucket, Key=s3_key, Range="bytes=0-127")["Body"].read()
    assert healed == pattern[:128]

    # Multi-chunk Multipart Upload: Part 1 = 66 MiB (2 chunks: 64 + 2 MiB), Part 2 = 6 MiB (1 chunk) => 3 chunks total
    mp_key = "mp-multichunk.bin"
    mp_create = s3.create_multipart_upload(Bucket=bucket, Key=mp_key)
    up_id = mp_create["UploadId"]
    p1_size = 66 * 1024 * 1024
    p2_size = 6 * 1024 * 1024
    p1_up = s3.upload_part(Bucket=bucket, Key=mp_key, UploadId=up_id, PartNumber=1, Body=_PatternReader(p1_size, pattern))
    p2_up = s3.upload_part(Bucket=bucket, Key=mp_key, UploadId=up_id, PartNumber=2, Body=_PatternReader(p2_size, pattern))
    mp_done = s3.complete_multipart_upload(
        Bucket=bucket,
        Key=mp_key,
        UploadId=up_id,
        MultipartUpload={"Parts": [
            {"PartNumber": 1, "ETag": p1_up["ETag"]},
            {"PartNumber": 2, "ETag": p2_up["ETag"]},
        ]},
    )
    assert mp_done["ETag"].strip('"').endswith("-2"), mp_done
    mp_obj_id = f"{bucket}/{mp_key}"
    mp_chunks = int(psql_scalar(repo_root, f"SELECT COUNT(*) FROM object_chunks WHERE object_id='{mp_obj_id}'"))
    assert mp_chunks == 3, f"Expected 3 chunks (64+2+6 MiB), got {mp_chunks}"

    # Verify AbortMultipartUpload deletes both staged physical chunk files & DB chunk rows immediately
    ab_key = "mp-abort-chunks.bin"
    ab_create = s3.create_multipart_upload(Bucket=bucket, Key=ab_key)
    ab_id = ab_create["UploadId"]
    s3.upload_part(Bucket=bucket, Key=ab_key, UploadId=ab_id, PartNumber=1, Body=b"abort-chunk-payload" * 1024)
    ab_obj_id = f"{bucket}/{ab_key}"
    assert int(psql_scalar(repo_root, f"SELECT COUNT(*) FROM object_chunks WHERE object_id='{ab_obj_id}'")) >= 1
    ab_hash = hashlib.sha256(ab_obj_id.encode("utf-8")).hexdigest()
    ab_chunk_path = f"/data/vault/objects/{ab_hash[:2]}/{ab_hash[2:4]}/{ab_hash}.v1.c0.dat"
    s3.abort_multipart_upload(Bucket=bucket, Key=ab_key, UploadId=ab_id)
    assert int(psql_scalar(repo_root, f"SELECT COUNT(*) FROM object_chunks WHERE object_id='{ab_obj_id}'")) == 0
    file_exists = run_cmd(
        ["docker", "exec", leader_container, "test", "-e", ab_chunk_path], cwd=repo_root, check=False
    ).returncode == 0
    assert not file_exists, f"Aborted multipart chunk file {ab_chunk_path} still exists on disk"

    # 3. Crash-window: kill leader mid-multi-chunk PUT with X-Idempotency-Key -> wait new leader -> retry cleanly
    print("[Chunk-CI] Testing leader SIGKILL mid-multi-chunk PUT + idempotent retry...")
    crash_key = f"ci-chunk/crash-{secrets.token_hex(4)}.bin"
    idem_key = f"chunk-crash-{secrets.token_hex(6)}"
    crash_total = 130 * 1024 * 1024
    kill_conn = http.client.HTTPConnection("127.0.0.1", leader_port, timeout=30)
    kill_conn.putrequest("PUT", f"/api/v1/objects?key={urllib.parse.quote(crash_key, safe='')}")
    kill_conn.putheader("X-API-Key", api_key)
    kill_conn.putheader("X-Idempotency-Key", idem_key)
    kill_conn.putheader("Content-Type", "application/octet-stream")
    kill_conn.putheader("Content-Length", str(crash_total))
    kill_conn.endheaders()

    crash_sent = 0
    try:
        while crash_sent < 72 * 1024 * 1024:
            kill_conn.send(pattern)
            crash_sent += STREAM_BUF
        run_cmd(["docker", "kill", "-s", "KILL", leader_container], cwd=repo_root)
    except Exception:
        pass
    finally:
        kill_conn.close()

    active_after_kill = int(psql_scalar(
        repo_root, f"SELECT COUNT(*) FROM objects WHERE object_id='{crash_key}' AND status='ACTIVE'"
    ))
    assert active_after_kill == 0, f"Incomplete multi-chunk upload committed ACTIVE rows: {active_after_kill}"

    new_leader_port, _ = wait_for_leader(
        api_key, min_active=2, timeout_s=60, exclude_container=leader_container
    )
    retry_hash = hashlib.sha256()
    retry_conn = http.client.HTTPConnection("127.0.0.1", new_leader_port, timeout=300)
    retry_conn.putrequest("PUT", f"/api/v1/objects?key={urllib.parse.quote(crash_key, safe='')}")
    retry_conn.putheader("X-API-Key", api_key)
    retry_conn.putheader("X-Idempotency-Key", idem_key)
    retry_conn.putheader("Content-Type", "application/octet-stream")
    retry_conn.putheader("Content-Length", str(crash_total))
    retry_conn.endheaders()
    retry_sent = 0
    while retry_sent < crash_total:
        to_send = min(STREAM_BUF, crash_total - retry_sent)
        chunk = pattern if to_send == STREAM_BUF else pattern[:to_send]
        retry_hash.update(chunk)
        retry_conn.send(chunk)
        retry_sent += to_send
    retry_resp = retry_conn.getresponse()
    retry_body = retry_resp.read().decode("utf-8", errors="replace")
    retry_conn.close()
    assert retry_resp.status == 201, f"Retry after leader kill failed ({retry_resp.status}): {retry_body}"
    assert json.loads(retry_body)["checksum"] == retry_hash.hexdigest()

    active_after_retry = int(psql_scalar(
        repo_root, f"SELECT COUNT(*) FROM objects WHERE object_id='{crash_key}' AND status='ACTIVE'"
    ))
    assert active_after_retry == 1, f"Expected strictly 1 ACTIVE version, found {active_after_retry}"

    # Restart killed container cleanly
    run_cmd(["docker", "start", leader_container], cwd=repo_root, check=False)
    print("[Chunk-CI] ALL 1 GiB bounded-heap, cross-chunk Range, bit-rot, multi-chunk multipart & leader-kill checks PASSED.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-compose", action="store_true", help="Reuse an already-running 3-node Compose cluster")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    env, api_key = read_compose_env(repo_root)
    started_here = False
    try:
        if not args.skip_compose:
            print("[Chunk-CI] Starting 3-node Vault Compose cluster...")
            run_cmd(
                ["docker", "compose", "up", "-d", "--build", "postgres", "vault-node-1", "vault-node-2", "vault-node-3"],
                cwd=repo_root,
                env=env,
            )
            started_here = True
        run_suite(repo_root, api_key)
        return 0
    except Exception:
        log_dir = repo_root / "vault-node" / "target" / "smoke-logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        ps_out = subprocess.run(
            ["docker", "compose", "ps"], cwd=repo_root, env=env, capture_output=True, text=True
        )
        (log_dir / "chunking-ci-ps.txt").write_text(ps_out.stdout + "\n" + ps_out.stderr, encoding="utf-8")
        logs_out = subprocess.run(
            ["docker", "compose", "logs", "--no-color", "--tail=300"],
            cwd=repo_root, env=env, capture_output=True, text=True,
        )
        (log_dir / "chunking-ci-compose.log").write_text(
            logs_out.stdout + "\n" + logs_out.stderr, encoding="utf-8"
        )
        raise
    finally:
        if started_here:
            subprocess.run(
                ["docker", "compose", "down", "-v", "--remove-orphans"],
                cwd=repo_root,
                env=env,
                capture_output=True,
            )


if __name__ == "__main__":
    sys.exit(main())
