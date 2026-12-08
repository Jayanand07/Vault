#!/usr/bin/env python3
"""
3-Node Compose Leader-Kill Chaos Test:
1. Starts postgres + vault-node-1..3 via docker compose.
2. Waits for 3 active nodes and an elected leader.
3. Streams a multi-MB PUT with X-Idempotency-Key to the leader and sends SIGKILL
   to the leader container mid-PUT.
4. Verifies in PostgreSQL that no committed ACTIVE version exists below quorum (W=2).
5. Waits for a surviving node to win leader election, retries the exact same PUT
   with the same X-Idempotency-Key, and asserts:
   - Retried PUT returns 201 with matching SHA-256 and size
   - Replaying the same X-Idempotency-Key returns 201 + X-Idempotency-Replayed: true
   - PostgreSQL contains strictly 1 ACTIVE version for the object
   - Zero committed ACTIVE versions have fewer than W (2) HEALTHY replicas
   - GET returns exact byte-for-byte payload
"""

import argparse
import hashlib
import http.client
import json
import os
import pathlib
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


PORT_MAP = {
    "vault-node-1:8080": (8081, "vault-node-1"),
    "vault-node-2:8080": (8082, "vault-node-2"),
    "vault-node-3:8080": (8083, "vault-node-3"),
}


def run_cmd(args, cwd, env=None, check=True):
    return subprocess.run(
        args,
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
        check=check,
    )


def http_json(url, method="GET", headers=None, data=None, timeout=10):
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()
    except Exception as e:
        return 0, {}, str(e).encode("utf-8")


def psql_scalar(repo_root, env, sql):
    res = run_cmd(
        ["docker", "exec", "vault-postgres", "psql", "-U", "vault", "-d", "vault", "-t", "-A", "-c", sql],
        cwd=repo_root,
        env=env,
    )
    return res.stdout.strip()


def ensure_compose_env(repo_root):
    env = os.environ.copy()
    created_env = False
    created_secret = False

    secrets_dir = repo_root / "secrets"
    secrets_dir.mkdir(exist_ok=True)
    db_pass_file = secrets_dir / "db_password.txt"
    if not db_pass_file.exists():
        db_pass_file.write_text(secrets.token_hex(16), encoding="utf-8")
        created_secret = True

    dotenv_path = repo_root / ".env"
    api_key = ""
    existing_keys = set()

    if not dotenv_path.exists():
        api_key = secrets.token_hex(16)
        dotenv_path.write_text(
            f"VAULT_NODE_SECRET={secrets.token_hex(16)}\n"
            f"VAULT_API_KEYS={api_key}\n"
            f"VAULT_METADATA_HMAC_KEY_ID=v1\n"
            f"VAULT_METADATA_HMAC_KEY={secrets.token_hex(32)}\n"
            f"VAULT_METADATA_HMAC_ALLOW_LEGACY_UNSIGNED=false\n"
            f"VAULT_S3_MASTER_KEY_ID=s3k1\n"
            f"VAULT_S3_MASTER_KEY={secrets.token_hex(32)}\n"
            f"GF_SECURITY_ADMIN_PASSWORD={secrets.token_hex(16)}\n",
            encoding="utf-8",
        )
        created_env = True
    else:
        for line in dotenv_path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip()
                if v:
                    existing_keys.add(k)
                if k == "VAULT_API_KEYS" and v:
                    api_key = v.split(",")[0].strip()

        if not api_key:
            api_key = env.get("VAULT_API_KEYS") or secrets.token_hex(16)
            env.setdefault("VAULT_API_KEYS", api_key)
        if "VAULT_NODE_SECRET" not in existing_keys:
            env.setdefault("VAULT_NODE_SECRET", secrets.token_hex(16))
        if "VAULT_METADATA_HMAC_KEY" not in existing_keys:
            env.setdefault("VAULT_METADATA_HMAC_KEY", secrets.token_hex(32))
        if "VAULT_S3_MASTER_KEY" not in existing_keys:
            env.setdefault("VAULT_S3_MASTER_KEY", secrets.token_hex(32))
        if "GF_SECURITY_ADMIN_PASSWORD" not in existing_keys:
            env.setdefault("GF_SECURITY_ADMIN_PASSWORD", secrets.token_hex(16))

    return env, api_key, created_env, created_secret


def wait_for_cluster(api_key, ports=(8081, 8082, 8083), expected_active=3, exclude_leader_id=None, timeout_s=60):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        for port in ports:
            status, _, body = http_json(
                f"http://127.0.0.1:{port}/api/v1/cluster/status",
                headers={"X-API-Key": api_key},
                timeout=3,
            )
            if status == 200:
                try:
                    data = json.loads(body.decode("utf-8"))
                except Exception:
                    continue
                leader_id = data.get("leaderId")
                leader_addr = data.get("leaderAddress")
                active_count = data.get("activeNodeCount", 0)
                if (
                    leader_id
                    and leader_id != "UNKNOWN"
                    and leader_addr in PORT_MAP
                    and active_count >= expected_active
                    and (exclude_leader_id is None or leader_id != exclude_leader_id)
                ):
                    return data
        time.sleep(1.5)
    raise RuntimeError(f"Timed out waiting for cluster leader (exclude={exclude_leader_id})")


def stream_put_and_kill_leader(leader_port, leader_container, object_id, idem_key, api_key, payload, repo_root, env):
    encoded_key = urllib.parse.quote(object_id, safe="")
    path = f"/api/v1/objects?key={encoded_key}"
    conn = http.client.HTTPConnection("127.0.0.1", leader_port, timeout=5)
    conn.putrequest("PUT", path)
    conn.putheader("X-API-Key", api_key)
    conn.putheader("X-Idempotency-Key", idem_key)
    conn.putheader("X-Vault-Durability", "STANDARD")
    conn.putheader("Content-Type", "application/octet-stream")
    conn.putheader("Content-Length", str(len(payload)))
    conn.endheaders()

    first_slice = len(payload) // 4
    chunk_size = 64 * 1024
    offset = 0
    while offset < first_slice:
        end = min(offset + chunk_size, first_slice)
        conn.send(payload[offset:end])
        offset = end

    print(f"[3/6] Sent {offset}/{len(payload)} bytes; sending SIGKILL to leader container {leader_container}...")
    run_cmd(["docker", "kill", "-s", "SIGKILL", leader_container], cwd=repo_root, env=env)

    # Attempt to push remaining bytes; expected to fail because leader died mid-PUT
    mid_put_status = None
    try:
        while offset < len(payload):
            end = min(offset + chunk_size, len(payload))
            conn.send(payload[offset:end])
            offset = end
        resp = conn.getresponse()
        mid_put_status = resp.status
    except Exception as exc:
        print(f"[3/6] Mid-PUT stream aborted after leader SIGKILL as expected: {type(exc).__name__}")
    finally:
        conn.close()

    if mid_put_status == 201:
        raise AssertionError("Mid-PUT unexpectedly succeeded with 201 despite SIGKILL after first quarter")


def main():
    parser = argparse.ArgumentParser(description="3-node Compose leader-kill chaos test")
    parser.add_argument("--keep-up", action="store_true", help="Leave Compose running after test")
    args = parser.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    env, api_key, created_env, created_secret = ensure_compose_env(repo_root)

    try:
        print("[1/6] Starting PostgreSQL + 3 Vault nodes via docker compose...")
        run_cmd(
            ["docker", "compose", "up", "-d", "--build", "postgres", "vault-node-1", "vault-node-2", "vault-node-3"],
            cwd=repo_root,
            env=env,
        )

        print("[2/6] Waiting for 3 active nodes and initial elected leader...")
        cluster = wait_for_cluster(api_key, ports=(8081, 8082, 8083), expected_active=3, timeout_s=90)
        old_leader_id = cluster["leaderId"]
        old_leader_addr = cluster["leaderAddress"]
        old_leader_port, old_leader_container = PORT_MAP[old_leader_addr]
        print(f"      Initial leader: {old_leader_container} ({old_leader_id}) on port {old_leader_port}, term {cluster['term']}")

        object_id = f"chaos/leader-kill-{int(time.time())}.bin"
        idem_key = f"chaos-kill-idem-{secrets.token_hex(8)}"
        payload = (b"VAULT_LEADER_KILL_CHAOS_BLOCK_" * 140000)[:4 * 1024 * 1024]  # 4 MiB deterministic payload
        expected_sha = hashlib.sha256(payload).hexdigest()

        stream_put_and_kill_leader(
            old_leader_port, old_leader_container, object_id, idem_key, api_key, payload, repo_root, env
        )

        # Verify in Postgres that no ACTIVE version exists below quorum (W=2)
        sql_safe_id = object_id.replace("'", "''")
        under_quorum_mid = psql_scalar(
            repo_root,
            env,
            f"SELECT COUNT(*) FROM objects o WHERE o.object_id = '{sql_safe_id}' AND o.status = 'ACTIVE' "
            f"AND (SELECT COUNT(*) FROM replicas r WHERE r.object_id = o.object_id AND r.version = o.version AND r.status = 'HEALTHY') < 2;",
        )
        assert under_quorum_mid == "0", f"Found ACTIVE version committed below quorum W=2 mid-failover: {under_quorum_mid}"

        surviving_ports = tuple(p for p in (8081, 8082, 8083) if p != old_leader_port)
        print("[4/6] Waiting for surviving nodes to elect a new leader...")
        new_cluster = wait_for_cluster(
            api_key, ports=surviving_ports, expected_active=2, exclude_leader_id=old_leader_id, timeout_s=60
        )
        new_leader_addr = new_cluster["leaderAddress"]
        new_leader_port, new_leader_container = PORT_MAP[new_leader_addr]
        print(f"      New leader: {new_leader_container} ({new_cluster['leaderId']}) on port {new_leader_port}, term {new_cluster['term']}")

        print("[5/6] Retrying PUT with identical X-Idempotency-Key against new leader...")
        encoded_key = urllib.parse.quote(object_id, safe="")
        put_url = f"http://127.0.0.1:{new_leader_port}/api/v1/objects?key={encoded_key}"
        put_headers = {
            "X-API-Key": api_key,
            "X-Idempotency-Key": idem_key,
            "X-Vault-Durability": "STANDARD",
            "Content-Type": "application/octet-stream",
            "Content-Length": str(len(payload)),
        }

        retry_status = 0
        retry_body = b""
        for _ in range(30):
            retry_status, _, retry_body = http_json(put_url, method="PUT", headers=put_headers, data=payload, timeout=30)
            if retry_status == 201:
                break
            if retry_status in (307, 409):
                time.sleep(2)
                continue
            raise AssertionError(f"Unexpected retry PUT response HTTP {retry_status}: {retry_body.decode('utf-8', 'replace')}")

        assert retry_status == 201, f"Retried PUT failed to return 201 (got {retry_status})"
        retry_json = json.loads(retry_body.decode("utf-8"))
        assert retry_json.get("objectId") == object_id, f"Unexpected objectId: {retry_json}"
        assert retry_json.get("checksum") == expected_sha, f"Checksum mismatch in retry JSON: {retry_json}"
        assert retry_json.get("size") == len(payload), f"Size mismatch in retry JSON: {retry_json}"

        # Replay identical X-Idempotency-Key once more to verify idempotent replay header & identical payload
        replay_status, replay_headers, replay_body = http_json(
            put_url, method="PUT", headers=put_headers, data=payload, timeout=15
        )
        assert replay_status == 201, f"Expected 201 on replay, got {replay_status}"
        replayed_hdr = next((v for k, v in replay_headers.items() if k.lower() == "x-idempotency-replayed"), None)
        assert replayed_hdr == "true", f"Expected X-Idempotency-Replayed: true, got {replay_headers}"
        assert json.loads(replay_body.decode("utf-8")) == retry_json, "Idempotent replay body diverged"

        inspect_status, _, inspect_body = http_json(
            f"http://127.0.0.1:{new_leader_port}/api/v1/objects/inspect?key={encoded_key}",
            headers={"X-API-Key": api_key},
            timeout=10,
        )
        assert inspect_status == 200, f"Inspect failed with {inspect_status}"
        inspect_json = json.loads(inspect_body.decode("utf-8"))
        assert inspect_json.get("status") == "ACTIVE", f"Expected ACTIVE inspect status: {inspect_json}"
        assert inspect_json.get("checksumSha256") == expected_sha, f"Inspect checksum mismatch: {inspect_json}"
        committed_version = int(inspect_json["version"])

        print("[6/6] Asserting DB invariants (1 ACTIVE version, quorum replicas >= W) and GET integrity...")
        active_count = psql_scalar(
            repo_root,
            env,
            f"SELECT COUNT(*) FROM objects WHERE object_id = '{sql_safe_id}' AND status = 'ACTIVE';",
        )
        assert active_count == "1", f"Expected strictly 1 ACTIVE version, found {active_count}"

        under_quorum_final = psql_scalar(
            repo_root,
            env,
            f"SELECT COUNT(*) FROM objects o WHERE o.object_id = '{sql_safe_id}' AND o.status = 'ACTIVE' "
            f"AND (SELECT COUNT(*) FROM replicas r WHERE r.object_id = o.object_id AND r.version = o.version AND r.status = 'HEALTHY') < 2;",
        )
        assert under_quorum_final == "0", f"Found ACTIVE version with <2 healthy replicas: {under_quorum_final}"

        healthy_replicas = int(
            psql_scalar(
                repo_root,
                env,
                f"SELECT COUNT(*) FROM replicas WHERE object_id = '{sql_safe_id}' "
                f"AND version = {committed_version} AND status = 'HEALTHY';",
            )
        )
        assert healthy_replicas >= 2, f"Expected >=2 healthy replicas for W=2, found {healthy_replicas}"

        get_status, _, get_body = http_json(
            f"http://127.0.0.1:{new_leader_port}/api/v1/objects?key={encoded_key}",
            headers={"X-API-Key": api_key},
            timeout=20,
        )
        assert get_status == 200, f"GET failed with {get_status}"
        assert hashlib.sha256(get_body).hexdigest() == expected_sha, "GET payload SHA-256 mismatch"

        print(
            f"[SUCCESS] Leader-kill chaos test passed: killed={old_leader_container}, "
            f"new_leader={new_leader_container}, active_versions={active_count}, "
            f"healthy_replicas={healthy_replicas}, checksum={expected_sha[:16]}..."
        )
    finally:
        if not args.keep_up:
            run_cmd(["docker", "compose", "down", "-v", "--remove-orphans"], cwd=repo_root, env=env, check=False)
            if created_env:
                (repo_root / ".env").unlink(missing_ok=True)
            if created_secret:
                (repo_root / "secrets" / "db_password.txt").unlink(missing_ok=True)


if __name__ == "__main__":
    main()
