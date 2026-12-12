#!/usr/bin/env python3
"""
End-to-end S3 compatibility verification against a live 3-node Vault Docker Compose cluster
using unmodified `boto3` (both default checksums and `request_checksum_calculation="when_required"`)
and `aws` CLI (`aws s3` / `aws s3api`).
"""

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError


ALL_PORTS = (8081, 8082, 8083)
ADDR_TO_PORT = {
    "vault-node-1:8080": 8081,
    "vault-node-2:8080": 8082,
    "vault-node-3:8080": 8083,
    "127.0.0.1:8081": 8081,
    "127.0.0.1:8082": 8082,
    "127.0.0.1:8083": 8083,
}


def run_cmd(args, cwd, env=None, check=True):
    proc = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command {args} failed ({proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def http_json(url, method="GET", headers=None, body=None, timeout=10):
    req = urllib.request.Request(url, method=method, data=body, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, dict(resp.headers), json.loads(raw.decode("utf-8")) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read()
        return e.code, dict(e.headers), raw.decode("utf-8", errors="replace")


def require_compose_secrets(repo_root: Path):
    env = os.environ.copy()
    db_pass = repo_root / "secrets" / "db_password.txt"
    if not db_pass.is_file() or not db_pass.read_text(encoding="utf-8").strip():
        raise RuntimeError("Missing or empty secrets/db_password.txt")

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
            raise RuntimeError(f"Missing required secret {var} in environment or .env")
        env[var] = val

    api_key = env["VAULT_API_KEYS"].split(",")[0].strip()
    return env, api_key


def wait_for_cluster(api_key: str, timeout_s=120):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        for port in ALL_PORTS:
            try:
                status, _, data = http_json(
                    f"http://127.0.0.1:{port}/api/v1/cluster/status",
                    headers={"X-API-Key": api_key},
                    timeout=3,
                )
            except (urllib.error.URLError, OSError):
                continue
            if status == 200 and isinstance(data, dict):
                leader_addr = data.get("leaderAddress")
                if data.get("activeNodeCount", 0) >= 3 and leader_addr in ADDR_TO_PORT:
                    leader_port = ADDR_TO_PORT[leader_addr]
                    follower_port = next(p for p in ALL_PORTS if p != leader_port)
                    return leader_port, follower_port
        time.sleep(2)
    raise RuntimeError("Cluster did not reach 3 active nodes with elected leader within timeout")


def make_s3_client(endpoint_port: int, access_key: str, secret_key: str, checksum_mode: str = "default"):
    kwargs = {
        "signature_version": "s3v4",
        "s3": {"addressing_style": "path"},
        "retries": {"max_attempts": 1},
        "read_timeout": 120,
        "connect_timeout": 10,
    }
    if checksum_mode == "when_required":
        kwargs["request_checksum_calculation"] = "when_required"
        kwargs["response_checksum_validation"] = "when_required"
    try:
        cfg = Config(**kwargs)
    except TypeError:
        kwargs.pop("request_checksum_calculation", None)
        kwargs.pop("response_checksum_validation", None)
        cfg = Config(**kwargs)

    return boto3.client(
        "s3",
        endpoint_url=f"http://127.0.0.1:{endpoint_port}/s3",
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name="us-east-1",
        config=cfg,
    )


def verify_boto3_suite(leader_port: int, follower_port: int, admin_key: str):
    # 1. Create scoped S3 credentials via admin API
    status, _, cred = http_json(
        f"http://127.0.0.1:{leader_port}/api/v1/admin/s3-credentials",
        method="POST",
        headers={"X-API-Key": admin_key, "Content-Type": "application/json"},
        body=json.dumps({"name": "ci-boto3-suite", "scopes": ["read", "write"]}).encode("utf-8"),
    )
    assert status == 201, f"Failed creating S3 credentials: {status} {cred}"
    access_key = cred["accessKeyId"]
    secret_key = cred["secretAccessKey"]
    print(f"[S3-Compat] Provisioned temporary S3 key {access_key}")

    # Test against follower port for mutations too, proving transparent follower-to-leader forwarding!
    for label, ep_port, cs_mode in (
        ("default-checksums-via-leader", leader_port, "default"),
        ("when-required-via-follower", follower_port, "when_required"),
    ):
        print(f"[S3-Compat] Running boto3 suite ({label}, endpoint port {ep_port})...")
        s3 = make_s3_client(ep_port, access_key, secret_key, checksum_mode=cs_mode)
        bucket = f"vault-ci-{cs_mode.replace('_', '-')}-{secrets.token_hex(3)}"

        # CreateBucket + HeadBucket + ListBuckets
        s3.create_bucket(Bucket=bucket)
        s3.head_bucket(Bucket=bucket)
        bucket_names = [b["Name"] for b in s3.list_buckets()["Buckets"]]
        assert bucket in bucket_names, f"{bucket} missing from {bucket_names}"

        # Missing bucket -> 404
        try:
            s3.head_bucket(Bucket=f"{bucket}-missing")
            raise AssertionError("Expected 404 for nonexistent bucket")
        except ClientError as ce:
            assert ce.response["ResponseMetadata"]["HTTPStatusCode"] == 404

        # Small object PUT + HEAD + GET + Range + Copy
        small_data = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        expected_small_md5 = hashlib.md5(small_data).hexdigest()
        put_res = s3.put_object(Bucket=bucket, Key="docs/sample.txt", Body=small_data, ContentType="text/plain")
        assert put_res["ETag"].strip('"') == expected_small_md5

        # Empty (0-byte) object PUT + HEAD + GET across replication
        empty_res = s3.put_object(Bucket=bucket, Key="empty.bin", Body=b"")
        assert empty_res["ETag"].strip('"') == hashlib.md5(b"").hexdigest()
        assert s3.head_object(Bucket=bucket, Key="empty.bin")["ContentLength"] == 0
        assert s3.get_object(Bucket=bucket, Key="empty.bin")["Body"].read() == b""

        head_res = s3.head_object(Bucket=bucket, Key="docs/sample.txt")
        assert head_res["ContentLength"] == len(small_data)
        assert head_res["ETag"].strip('"') == expected_small_md5

        get_res = s3.get_object(Bucket=bucket, Key="docs/sample.txt")
        assert get_res["Body"].read() == small_data

        range_res = s3.get_object(Bucket=bucket, Key="docs/sample.txt", Range="bytes=10-15")
        assert range_res["ResponseMetadata"]["HTTPStatusCode"] == 206
        assert range_res["Body"].read() == b"ABCDEF"
        assert range_res["ContentRange"] == f"bytes 10-15/{len(small_data)}"

        copy_res = s3.copy_object(
            Bucket=bucket,
            Key="docs/sample-copy.txt",
            CopySource={"Bucket": bucket, "Key": "docs/sample.txt"},
        )
        assert copy_res["CopyObjectResult"]["ETag"].strip('"') == expected_small_md5
        assert s3.get_object(Bucket=bucket, Key="docs/sample-copy.txt")["Body"].read() == small_data

        # ListObjectsV2 pagination + delimiter
        for k in ("top1.txt", "top2.txt", "alpha/a.txt", "alpha/b.txt", "beta/c.txt"):
            s3.put_object(Bucket=bucket, Key=k, Body=k.encode("utf-8"))

        keys_found = []
        prefixes_found = []
        paginator = s3.get_paginator("list_objects_v2")
        page_count = 0
        for page in paginator.paginate(
            Bucket=bucket, Delimiter="/", PaginationConfig={"PageSize": 2}
        ):
            page_count += 1
            keys_found.extend(obj["Key"] for obj in page.get("Contents", []))
            prefixes_found.extend(cp["Prefix"] for cp in page.get("CommonPrefixes", []))
        assert page_count >= 3, f"Expected >= 3 pages with PageSize=2, got {page_count}"
        assert "top1.txt" in keys_found and "top2.txt" in keys_found
        assert set(["docs/", "alpha/", "beta/"]).issubset(set(prefixes_found)), prefixes_found

        # Presigned GET + PUT
        presigned_put_url = s3.generate_presigned_url(
            "put_object",
            Params={"Bucket": bucket, "Key": "presigned/file.txt"},
            ExpiresIn=300,
        )
        presigned_bytes = b"uploaded-via-boto3-presigned-put"
        pre_put_req = urllib.request.Request(presigned_put_url, method="PUT", data=presigned_bytes)
        with urllib.request.urlopen(pre_put_req, timeout=15) as r:
            assert r.status in (200, 201), r.status

        presigned_get_url = s3.generate_presigned_url(
            "get_object",
            Params={"Bucket": bucket, "Key": "presigned/file.txt"},
            ExpiresIn=300,
        )
        with urllib.request.urlopen(presigned_get_url, timeout=15) as r:
            assert r.status == 200
            assert r.read() == presigned_bytes

        # DeleteObject verification
        s3.delete_object(Bucket=bucket, Key="presigned/file.txt")
        try:
            s3.head_object(Bucket=bucket, Key="presigned/file.txt")
            raise AssertionError("Expected 404 after delete_object")
        except ClientError as ce:
            assert ce.response["ResponseMetadata"]["HTTPStatusCode"] == 404

        # Explicit Multipart ListParts + AbortMultipartUpload verification
        mpu = s3.create_multipart_upload(Bucket=bucket, Key="mpu/aborted.bin")
        up_id = mpu["UploadId"]
        s3.upload_part(Bucket=bucket, Key="mpu/aborted.bin", PartNumber=1, UploadId=up_id, Body=b"part-one-test")
        parts_resp = s3.list_parts(Bucket=bucket, Key="mpu/aborted.bin", UploadId=up_id)
        assert len(parts_resp["Parts"]) == 1 and parts_resp["Parts"][0]["PartNumber"] == 1
        s3.abort_multipart_upload(Bucket=bucket, Key="mpu/aborted.bin", UploadId=up_id)
        try:
            s3.list_parts(Bucket=bucket, Key="mpu/aborted.bin", UploadId=up_id)
            raise AssertionError("Expected 404 NoSuchUpload after abort")
        except ClientError as ce:
            assert ce.response["ResponseMetadata"]["HTTPStatusCode"] == 404

    # 2. Explicit 100 MB object via boto3 upload_fileobj (multipart >= 8 MB chunks!) + Range GET verification
    print("[S3-Compat] Testing 100 MB multipart object upload & verified read/range...")
    s3_leader = make_s3_client(leader_port, access_key, secret_key, checksum_mode="default")
    big_bucket = f"vault-ci-100mb-{secrets.token_hex(3)}"
    s3_leader.create_bucket(Bucket=big_bucket)
    chunk_1mb = (b"VAULT100MBTESTCHUNK_" * (1024 * 1024 // 20 + 1))[: 1024 * 1024]
    total_mb = 100
    expected_big_sha = hashlib.sha256()
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        big_path = Path(tf.name)
        for idx in range(total_mb):
            # Vary first 4 bytes per MiB so offset bugs cannot hide!
            block = idx.to_bytes(4, "big") + chunk_1mb[4:]
            tf.write(block)
            expected_big_sha.update(block)
    try:
        s3_leader.upload_file(str(big_path), big_bucket, "big/100mb.bin")
        head_big = s3_leader.head_object(Bucket=big_bucket, Key="big/100mb.bin")
        assert head_big["ContentLength"] == total_mb * 1024 * 1024
        assert "-" in head_big["ETag"], f"Expected multipart ETag with -N suffix, got {head_big['ETag']}"

        # Stream full 100 MB back and compare SHA-256
        actual_sha = hashlib.sha256()
        body_stream = s3_leader.get_object(Bucket=big_bucket, Key="big/100mb.bin")["Body"]
        while True:
            blk = body_stream.read(1024 * 1024)
            if not blk:
                break
            actual_sha.update(blk)
        assert actual_sha.hexdigest() == expected_big_sha.hexdigest(), "100 MB SHA-256 mismatch!"

        # Byte-range read from middle of 100 MB object (MiB index 50, first 4 bytes == 50)
        mid_offset = 50 * 1024 * 1024
        mid_range = s3_leader.get_object(
            Bucket=big_bucket, Key="big/100mb.bin", Range=f"bytes={mid_offset}-{mid_offset + 63}"
        )
        assert mid_range["ResponseMetadata"]["HTTPStatusCode"] == 206
        mid_bytes = mid_range["Body"].read()
        assert len(mid_bytes) == 64
        assert int.from_bytes(mid_bytes[:4], "big") == 50
    finally:
        big_path.unlink(missing_ok=True)

    # 3. Wrong secret -> 403 SignatureDoesNotMatch
    print("[S3-Compat] Verifying wrong secret returns 403 SignatureDoesNotMatch XML...")
    bad_s3 = make_s3_client(leader_port, access_key, "wrong-secret-" + secrets.token_hex(16))
    try:
        bad_s3.list_buckets()
        raise AssertionError("Expected 403 SignatureDoesNotMatch")
    except ClientError as ce:
        assert ce.response["ResponseMetadata"]["HTTPStatusCode"] == 403
        assert ce.response["Error"]["Code"] == "SignatureDoesNotMatch", ce.response

    return access_key, secret_key


def verify_aws_cli_suite(leader_port: int, access_key: str, secret_key: str):
    aws_bin = shutil.which("aws")
    if not aws_bin:
        raise RuntimeError("aws CLI is required on PATH for verify_s3_compat.py")

    print(f"[S3-Compat] Running aws-cli verification against port {leader_port}...")
    env = os.environ.copy()
    env["AWS_ACCESS_KEY_ID"] = access_key
    env["AWS_SECRET_ACCESS_KEY"] = secret_key
    env["AWS_DEFAULT_REGION"] = "us-east-1"
    endpoint = f"http://127.0.0.1:{leader_port}/s3"
    bucket = f"vault-awscli-{secrets.token_hex(3)}"

    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "hello.txt"
        dst = Path(tmp) / "downloaded.txt"
        range_out = Path(tmp) / "range.txt"
        src.write_bytes(b"AWS-CLI-Compatibility-Payload-2026")

        run_cmd([aws_bin, "--endpoint-url", endpoint, "s3", "mb", f"s3://{bucket}"], cwd=tmp, env=env)
        run_cmd([aws_bin, "--endpoint-url", endpoint, "s3", "cp", str(src), f"s3://{bucket}/cli/hello.txt"], cwd=tmp, env=env)

        ls_proc = run_cmd([aws_bin, "--endpoint-url", endpoint, "s3", "ls", f"s3://{bucket}/", "--recursive"], cwd=tmp, env=env)
        assert "cli/hello.txt" in ls_proc.stdout, ls_proc.stdout

        run_cmd([aws_bin, "--endpoint-url", endpoint, "s3", "cp", f"s3://{bucket}/cli/hello.txt", str(dst)], cwd=tmp, env=env)
        assert dst.read_bytes() == src.read_bytes()

        run_cmd(
            [
                aws_bin,
                "--endpoint-url",
                endpoint,
                "s3api",
                "get-object",
                "--bucket",
                bucket,
                "--key",
                "cli/hello.txt",
                "--range",
                "bytes=4-10",
                str(range_out),
            ],
            cwd=tmp,
            env=env,
        )
        assert range_out.read_bytes() == b"CLI-Com"

        run_cmd([aws_bin, "--endpoint-url", endpoint, "s3", "rm", f"s3://{bucket}/cli/hello.txt"], cwd=tmp, env=env)
        run_cmd([aws_bin, "--endpoint-url", endpoint, "s3", "rb", f"s3://{bucket}"], cwd=tmp, env=env)


def verify_concurrent_single_credential_puts(repo_root: Path, leader_port: int, access_key: str, secret_key: str):
    """
    Fires 20 concurrent small PUTs under ONE S3 credential against the live 3-node Compose + PG15 cluster,
    verifying zero 409/500 serialization failures on the hot credential_usage row.
    """
    print("[S3-Compat] Running 20 concurrent S3 PUTs under a single credential...")
    bucket = f"vault-ci-conc20-{secrets.token_hex(3)}"
    setup_client = make_s3_client(leader_port, access_key, secret_key, checksum_mode="when_required")
    setup_client.create_bucket(Bucket=bucket)

    payloads = {i: f"concurrent-quota-payload-{i:02d}-".encode("utf-8") + b"X" * 1024 for i in range(20)}

    def do_put(idx: int):
        client = make_s3_client(leader_port, access_key, secret_key, checksum_mode="when_required")
        key = f"conc/obj-{idx:02d}.bin"
        resp = client.put_object(Bucket=bucket, Key=key, Body=payloads[idx])
        assert resp["ETag"].strip('"') == hashlib.md5(payloads[idx]).hexdigest()
        return idx

    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(do_put, range(20)))
    assert len(results) == 20

    for idx, expected_body in payloads.items():
        got = setup_client.get_object(Bucket=bucket, Key=f"conc/obj-{idx:02d}.bin")["Body"].read()
        assert got == expected_body

    assert all(ch.isalnum() or ch in ("_", "-") for ch in access_key), f"Unexpected access_key format: {access_key}"
    usage_row = run_cmd(
        [
            "docker", "exec", "vault-postgres", "psql", "-U", "vault", "-d", "vault", "-t", "-A", "-c",
            f"SELECT used_bytes || ',' || reserved_bytes FROM credential_usage WHERE credential_id = 's3:{access_key}';",
        ],
        cwd=repo_root,
    ).stdout.strip()
    assert usage_row and "," in usage_row, f"Missing credential_usage row for s3:{access_key}: {usage_row!r}"
    used_b, reserved_b = (int(x) for x in usage_row.split(",", 1))
    expected_min = sum(len(v) for v in payloads.values())
    assert reserved_b == 0, f"Expected reserved_bytes == 0 after 20 concurrent PUTs, got {reserved_b}"
    assert used_b >= expected_min, f"Expected used_bytes >= {expected_min}, got {used_b}"
    print(f"[S3-Compat] 20/20 concurrent single-credential S3 PUTs succeeded & verified (used={used_b}, reserved={reserved_b}).")


def verify_revocation(leader_port: int, admin_key: str, access_key: str, secret_key: str):
    status, _, _ = http_json(
        f"http://127.0.0.1:{leader_port}/api/v1/admin/s3-credentials/{access_key}",
        method="DELETE",
        headers={"X-API-Key": admin_key},
    )
    assert status == 204, status
    revoked_s3 = make_s3_client(leader_port, access_key, secret_key)
    try:
        revoked_s3.list_buckets()
        raise AssertionError("Expected revoked credential to fail immediately")
    except ClientError as ce:
        assert ce.response["ResponseMetadata"]["HTTPStatusCode"] == 403
        assert ce.response["Error"]["Code"] == "InvalidAccessKeyId", ce.response


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-compose", action="store_true", help="Use an already-running 3-node Compose cluster")
    parser.add_argument("--skip-awscli", action="store_true", help="Skip aws-cli step when running boto3-only checks")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    env, admin_key = require_compose_secrets(repo_root)

    started_here = False
    try:
        if not args.skip_compose:
            print("[S3-Compat] Starting 3-node Vault Compose cluster...")
            run_cmd(
                ["docker", "compose", "up", "-d", "--build", "postgres", "vault-node-1", "vault-node-2", "vault-node-3"],
                cwd=repo_root,
                env=env,
            )
            started_here = True

        leader_port, follower_port = wait_for_cluster(admin_key, timeout_s=120)
        print(f"[S3-Compat] Cluster ready: leader_port={leader_port}, follower_port={follower_port}")

        access_key, secret_key = verify_boto3_suite(leader_port, follower_port, admin_key)
        verify_concurrent_single_credential_puts(repo_root, leader_port, access_key, secret_key)
        if not args.skip_awscli:
            verify_aws_cli_suite(leader_port, access_key, secret_key)
        verify_revocation(leader_port, admin_key, access_key, secret_key)
        print("[S3-Compat] ALL S3 boto3 + aws-cli compatibility checks PASSED.")
        return 0
    except Exception:
        log_dir = repo_root / "vault-node" / "target" / "smoke-logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        ps_out = subprocess.run(
            ["docker", "compose", "ps"], cwd=repo_root, env=env, capture_output=True, text=True
        )
        (log_dir / "s3-compat-ps.txt").write_text(ps_out.stdout + "\n" + ps_out.stderr, encoding="utf-8")
        logs_out = subprocess.run(
            ["docker", "compose", "logs", "--no-color", "--tail=300"],
            cwd=repo_root, env=env, capture_output=True, text=True,
        )
        (log_dir / "s3-compat-compose.log").write_text(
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
