#!/usr/bin/env python3
"""
3-Node Compose Soak & Random-Node Chaos Script:
- Runs continuous PUT / GET / DELETE traffic against a 3-node Compose cluster
  (defaults to 1800s / 30 min; pass --duration-seconds 300 for 5-min CI mode).
- Kills a random container (vault-node-1, vault-node-2, or vault-node-3 — not
  always the leader) with SIGKILL every --kill-interval-seconds (default 60s)
  and restarts it.
- Tracks every acknowledged non-deleted write and verifies 100% of them remain
  readable with exact SHA-256 checksums at the end.
- Reports p50 / p95 / p99 latencies across operations.
"""

import argparse
import hashlib
import json
import math
import os
import pathlib
import random
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


NODES = [
    ("vault-node-1", 8081, "vault-node-1:8080"),
    ("vault-node-2", 8082, "vault-node-2:8080"),
    ("vault-node-3", 8083, "vault-node-3:8080"),
]
ADDR_TO_PORT = {addr: port for _, port, addr in NODES}
ALL_PORTS = [port for _, port, _ in NODES]


def run_cmd(args, cwd, env=None, check=True):
    return subprocess.run(
        args,
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
        check=check,
    )


def http_call(url, method="GET", headers=None, data=None, timeout=15):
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


def require_compose_secrets(repo_root):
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

    for var in ("VAULT_NODE_SECRET", "VAULT_API_KEYS", "VAULT_METADATA_HMAC_KEY", "VAULT_S3_MASTER_KEY", "GF_SECURITY_ADMIN_PASSWORD"):
        val = env.get(var) or dotenv_vals.get(var, "")
        if not val:
            raise RuntimeError(f"Missing required secret {var} in environment or .env")
        env[var] = val

    api_key = env["VAULT_API_KEYS"].split(",")[0].strip()
    if not api_key:
        raise RuntimeError("VAULT_API_KEYS must contain at least one key")
    return env, api_key


def discover_cluster(api_key):
    for port in ALL_PORTS:
        status, _, body = http_call(
            f"http://127.0.0.1:{port}/api/v1/cluster/status",
            headers={"X-API-Key": api_key},
            timeout=3,
        )
        if status == 200:
            try:
                data = json.loads(body.decode("utf-8"))
            except Exception:
                continue
            leader_addr = data.get("leaderAddress")
            active_count = data.get("activeNodeCount", 0)
            if leader_addr in ADDR_TO_PORT and active_count >= 2:
                return data, port
    return None, None


def wait_for_cluster(api_key, min_active=3, timeout_s=90):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        for port in ALL_PORTS:
            status, _, body = http_call(
                f"http://127.0.0.1:{port}/api/v1/cluster/status",
                headers={"X-API-Key": api_key},
                timeout=3,
            )
            if status == 200:
                try:
                    data = json.loads(body.decode("utf-8"))
                except Exception:
                    continue
                if data.get("leaderAddress") in ADDR_TO_PORT and data.get("activeNodeCount", 0) >= min_active:
                    return data
        time.sleep(1.5)
    raise RuntimeError(f"Timed out waiting for cluster min_active={min_active}")


def leader_port_or_any(api_key):
    data, responding_port = discover_cluster(api_key)
    if data and data.get("leaderAddress") in ADDR_TO_PORT:
        return ADDR_TO_PORT[data["leaderAddress"]], data.get("leaderAddress")
    return responding_port or random.choice(ALL_PORTS), None


def percentile(sorted_vals, pct):
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return sorted_vals[idx]


def do_put(api_key, object_id, payload):
    encoded = urllib.parse.quote(object_id, safe="")
    idem = f"soak-{secrets.token_hex(8)}"
    port, _ = leader_port_or_any(api_key)
    deadline = time.time() + 35.0
    while time.time() < deadline:
        url = f"http://127.0.0.1:{port}/api/v1/objects?key={encoded}"
        t0 = time.perf_counter()
        status, hdrs, _ = http_call(
            url,
            method="PUT",
            headers={
                "X-API-Key": api_key,
                "X-Idempotency-Key": idem,
                "X-Vault-Durability": "STANDARD",
                "Content-Type": "application/octet-stream",
                "Content-Length": str(len(payload)),
            },
            data=payload,
            timeout=15,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if status in (200, 201):
            return True, elapsed_ms, status
        if status == 307:
            leader_hdr = next((v for k, v in hdrs.items() if k.lower() == "x-vault-leader-address"), None)
            if leader_hdr in ADDR_TO_PORT:
                port = ADDR_TO_PORT[leader_hdr]
                continue
        if status in (0, 307, 409, 503, 507):
            time.sleep(1.0)
            port, _ = leader_port_or_any(api_key)
            continue
        return False, elapsed_ms, status
    return False, 0.0, 0


def do_delete(api_key, object_id):
    encoded = urllib.parse.quote(object_id, safe="")
    port, _ = leader_port_or_any(api_key)
    deadline = time.time() + 35.0
    while time.time() < deadline:
        url = f"http://127.0.0.1:{port}/api/v1/objects?key={encoded}"
        t0 = time.perf_counter()
        status, hdrs, _ = http_call(
            url,
            method="DELETE",
            headers={"X-API-Key": api_key},
            timeout=15,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if status in (200, 204):
            return True, elapsed_ms, status
        if status == 307:
            leader_hdr = next((v for k, v in hdrs.items() if k.lower() == "x-vault-leader-address"), None)
            if leader_hdr in ADDR_TO_PORT:
                port = ADDR_TO_PORT[leader_hdr]
                continue
        if status in (0, 307, 409, 503):
            time.sleep(1.0)
            port, _ = leader_port_or_any(api_key)
            continue
        return False, elapsed_ms, status
    return False, 0.0, 0


def do_get_and_verify(api_key, object_id, expected_shas):
    if isinstance(expected_shas, str):
        expected_shas = {expected_shas}
    encoded = urllib.parse.quote(object_id, safe="")
    ports = list(ALL_PORTS)
    random.shuffle(ports)
    for port in ports:
        t0 = time.perf_counter()
        status, _, body = http_call(
            f"http://127.0.0.1:{port}/api/v1/objects?key={encoded}",
            method="GET",
            headers={"X-API-Key": api_key},
            timeout=15,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if status == 200:
            actual_sha = hashlib.sha256(body).hexdigest()
            if actual_sha not in expected_shas:
                raise AssertionError(
                    f"CHECKSUM MISMATCH on GET {object_id} (port {port}): expected one of {sorted(expected_shas)}, got {actual_sha}"
                )
            return True, elapsed_ms, status
        if status in (0, 502, 503):
            continue
        return False, elapsed_ms, status
    return False, 0.0, 0


def main():
    parser = argparse.ArgumentParser(description="Vault 3-node Compose Soak & Random-Node Chaos Test")
    parser.add_argument("--duration-seconds", type=int, default=1800, help="Total soak duration (default 1800 = 30 min)")
    parser.add_argument("--kill-interval-seconds", type=int, default=60, help="Seconds between random node kills (default 60)")
    parser.add_argument("--workers", type=int, default=2, help="Concurrent load worker threads")
    parser.add_argument("--keep-up", action="store_true", help="Keep Compose stack running on exit")
    args = parser.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    env, api_key = require_compose_secrets(repo_root)

    try:
        print(f"[1/4] Starting Compose stack for {args.duration_seconds}s soak (kill interval {args.kill_interval_seconds}s)...")
        run_cmd(
            ["docker", "compose", "up", "-d", "--build", "postgres", "vault-node-1", "vault-node-2", "vault-node-3"],
            cwd=repo_root,
            env=env,
        )
        wait_for_cluster(api_key, min_active=3, timeout_s=90)
        print("[2/4] All 3 nodes healthy and leader elected. Starting workload + chaos...")

        stop_event = threading.Event()
        stats_lock = threading.Lock()
        latencies = {"PUT": [], "GET": [], "DELETE": []}
        counts = {"PUT_OK": 0, "GET_OK": 0, "DELETE_OK": 0, "ERRORS": 0, "KILLS": 0}
        leader_recovery_secs = []
        acked_objects = {}  # object_id -> sha256 (guarded per worker namespace)
        worker_errors = []

        def load_worker(worker_id):
            rng = random.Random(1000 + worker_id)
            local_acked = {}
            seq = 0
            while not stop_event.is_set():
                try:
                    choice = rng.random()
                    if len(local_acked) < 5 or choice < 0.50:
                        seq += 1
                        obj_id = f"soak/w{worker_id}/item-{seq % 40}.bin"
                        size = rng.randint(1024, 65536)
                        payload = (f"worker={worker_id}:seq={seq}:".encode("utf-8") * ((size // 20) + 1))[:size]
                        sha = hashlib.sha256(payload).hexdigest()
                        ok, ms, status = do_put(api_key, obj_id, payload)
                        with stats_lock:
                            if ok:
                                latencies["PUT"].append(ms)
                                counts["PUT_OK"] += 1
                                acked_objects[obj_id] = {sha}
                                local_acked[obj_id] = {sha}
                            else:
                                counts["ERRORS"] += 1
                                # An overwrite interrupted by SIGKILL may have committed server-side
                                # before the HTTP response reached the client; either prior or new SHA is linearizable.
                                if obj_id in local_acked:
                                    local_acked[obj_id].add(sha)
                                    acked_objects[obj_id] = set(local_acked[obj_id])
                    elif choice < 0.85 and local_acked:
                        obj_id = rng.choice(list(local_acked.keys()))
                        expected_shas = set(local_acked[obj_id])
                        ok, ms, status = do_get_and_verify(api_key, obj_id, expected_shas)
                        with stats_lock:
                            if ok:
                                latencies["GET"].append(ms)
                                counts["GET_OK"] += 1
                            else:
                                counts["ERRORS"] += 1
                    elif len(local_acked) > 6:
                        obj_id = rng.choice(list(local_acked.keys()))
                        ok, ms, status = do_delete(api_key, obj_id)
                        with stats_lock:
                            if ok:
                                latencies["DELETE"].append(ms)
                                counts["DELETE_OK"] += 1
                                acked_objects.pop(obj_id, None)
                                local_acked.pop(obj_id, None)
                            else:
                                counts["ERRORS"] += 1
                                # An ambiguous DELETE interrupted by SIGKILL may have tombstoned the key.
                                acked_objects.pop(obj_id, None)
                                local_acked.pop(obj_id, None)
                except Exception as exc:
                    with stats_lock:
                        worker_errors.append(f"worker-{worker_id}: {exc}")
                time.sleep(0.1)

        def chaos_killer():
            rng = random.Random()
            next_kill = time.time() + args.kill_interval_seconds
            while not stop_event.is_set():
                now = time.time()
                if now < next_kill:
                    stop_event.wait(min(1.0, next_kill - now))
                    continue

                # Ensure all 3 nodes are back up before killing another so W=2 quorum holds
                try:
                    wait_for_cluster(api_key, min_active=3, timeout_s=45)
                except Exception:
                    run_cmd(["docker", "compose", "up", "-d", "vault-node-1", "vault-node-2", "vault-node-3"], cwd=repo_root, env=env, check=False)
                    wait_for_cluster(api_key, min_active=2, timeout_s=45)

                container, port, addr = rng.choice(NODES)
                cluster_info, _ = discover_cluster(api_key)
                old_term = cluster_info.get("term", 0) if cluster_info else 0
                is_leader = cluster_info and cluster_info.get("leaderAddress") == addr
                role = "LEADER" if is_leader else "FOLLOWER"
                print(f"  [CHAOS] Killing random node {container} ({role}, term={old_term}) via SIGKILL...")
                kill_t0 = time.perf_counter()
                run_cmd(["docker", "kill", "-s", "SIGKILL", container], cwd=repo_root, env=env)
                if is_leader:
                    failover_deadline = time.time() + 45.0
                    new_leader_addr = None
                    new_term = old_term
                    while time.time() < failover_deadline:
                        info, _ = discover_cluster(api_key)
                        if info:
                            cand_addr = info.get("leaderAddress")
                            cand_term = info.get("term", 0)
                            if cand_addr and (cand_addr != addr or cand_term > old_term):
                                new_leader_addr = cand_addr
                                new_term = cand_term
                                break
                        time.sleep(0.5)
                    recovery_s = time.perf_counter() - kill_t0
                    leader_recovery_secs.append(recovery_s)
                    print(
                        f"  [CHAOS] Leader failover recovered in {recovery_s:.2f}s "
                        f"(new_leader={new_leader_addr}, term={old_term}->{new_term})"
                    )
                else:
                    time.sleep(3)
                print(f"  [CHAOS] Restarting {container}...")
                run_cmd(["docker", "start", container], cwd=repo_root, env=env)
                with stats_lock:
                    counts["KILLS"] += 1
                next_kill = time.time() + args.kill_interval_seconds

        workers = [threading.Thread(target=load_worker, args=(i,), daemon=True) for i in range(args.workers)]
        killer = threading.Thread(target=chaos_killer, daemon=True)

        start_time = time.time()
        for w in workers:
            w.start()
        killer.start()

        while time.time() - start_time < args.duration_seconds:
            remaining = args.duration_seconds - (time.time() - start_time)
            time.sleep(min(15.0, max(0.5, remaining)))
            with stats_lock:
                if worker_errors:
                    raise AssertionError(f"Worker encountered integrity/fatal error: {worker_errors}")
                print(
                    f"  [PROGRESS {int(time.time() - start_time)}/{args.duration_seconds}s] "
                    f"PUT={counts['PUT_OK']} GET={counts['GET_OK']} DEL={counts['DELETE_OK']} "
                    f"KILLS={counts['KILLS']} LIVE_ACKED={len(acked_objects)}"
                )

        stop_event.set()
        killer.join(timeout=60)
        for w in workers:
            w.join(timeout=30)

        if worker_errors:
            raise AssertionError(f"Worker errors detected: {worker_errors}")

        print("[3/4] Stabilizing all 3 nodes and verifying every acknowledged write...")
        run_cmd(["docker", "compose", "up", "-d", "postgres", "vault-node-1", "vault-node-2", "vault-node-3"], cwd=repo_root, env=env)
        wait_for_cluster(api_key, min_active=3, timeout_s=90)

        assert counts["PUT_OK"] > 0, "Zero PUTs succeeded during soak"
        assert counts["KILLS"] >= 1, f"Expected >=1 random node kill/restart during soak, observed {counts['KILLS']}"
        assert len(acked_objects) > 0, "Expected live acknowledged writes at end of soak"

        verified = 0
        for obj_id, expected_shas in sorted(acked_objects.items()):
            ok, ms, status = do_get_and_verify(api_key, obj_id, expected_shas)
            assert ok, f"Acknowledged write {obj_id} failed final verification read (status={status})"
            latencies["GET"].append(ms)
            verified += 1

        all_latencies = sorted(latencies["PUT"] + latencies["GET"] + latencies["DELETE"])
        put_sorted = sorted(latencies["PUT"])
        get_sorted = sorted(latencies["GET"])
        del_sorted = sorted(latencies["DELETE"])

        print("[4/4] Soak & Chaos Verification Complete:")
        print(
            f"  Operations : PUT={counts['PUT_OK']}, GET={counts['GET_OK']} (+{verified} final verified), "
            f"DELETE={counts['DELETE_OK']}, RandomKills={counts['KILLS']}, TransientErrors={counts['ERRORS']}"
        )
        print(
            f"  Latencies  : overall_p50={percentile(all_latencies, 50):.1f}ms "
            f"overall_p95={percentile(all_latencies, 95):.1f}ms "
            f"overall_p99={percentile(all_latencies, 99):.1f}ms"
        )
        print(
            f"  Breakdown  : PUT_p99={percentile(put_sorted, 99):.1f}ms "
            f"GET_p99={percentile(get_sorted, 99):.1f}ms "
            f"DELETE_p99={percentile(del_sorted, 99):.1f}ms"
        )
        if leader_recovery_secs:
            print(
                f"  Failover   : LeaderKills={len(leader_recovery_secs)}, "
                f"RecoveryTime(s)=[min={min(leader_recovery_secs):.2f}, "
                f"avg={sum(leader_recovery_secs)/len(leader_recovery_secs):.2f}, "
                f"max={max(leader_recovery_secs):.2f}]"
            )
        else:
            print("  Failover   : LeaderKills=0 (all random kills targeted followers)")
        print(f"[SUCCESS] Verified {verified}/{len(acked_objects)} acknowledged writes with exact SHA-256!")
    finally:
        if not args.keep_up:
            run_cmd(["docker", "compose", "down", "-v", "--remove-orphans"], cwd=repo_root, env=env, check=False)


if __name__ == "__main__":
    main()
