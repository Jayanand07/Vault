#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

LOG_DIR="${PROJECT_ROOT}/vault-node/target/smoke-logs"
BACKUP_ROOT="$(mktemp -d)"
SINK_CONTAINER="vault-alert-sink-ci"
SINK_FILE="${BACKUP_ROOT}/alerts.jsonl"

cleanup() {
  EXIT_CODE=$?
  if [ "$EXIT_CODE" -ne 0 ]; then
    mkdir -p "$LOG_DIR"
    docker compose ps -a > "$LOG_DIR/monitoring-ps.txt" 2>&1 || true
    docker compose logs --no-color prometheus alertmanager vault-node-1 vault-node-2 vault-node-3 > "$LOG_DIR/monitoring.log" 2>&1 || true
    docker logs "$SINK_CONTAINER" > "$LOG_DIR/alert-sink.log" 2>&1 || true
    echo "=== Monitoring/Backup Failure Snapshot (saved to ${LOG_DIR}) ==="
    cat "$LOG_DIR/monitoring-ps.txt" || true
    tail -n 120 "$LOG_DIR/monitoring.log" || true
  fi
  docker rm -f "$SINK_CONTAINER" >/dev/null 2>&1 || true
  docker compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$BACKUP_ROOT"
}
trap cleanup EXIT

if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

API_KEY="${VAULT_API_KEYS%%,*}"
if [ -z "${API_KEY:-}" ]; then
  echo "ERROR: VAULT_API_KEYS must be set via environment or .env" >&2
  exit 1
fi

wait_healthy() {
  for port in 8081 8082 8083; do
    ready=0
    for _ in $(seq 1 45); do
      if curl -fsS "http://localhost:${port}/actuator/health" | grep -q '"status":"UP"'; then
        ready=1
        break
      fi
      sleep 2
    done
    if [ "$ready" -ne 1 ]; then
      echo "ERROR: Node on port ${port} failed to become healthy" >&2
      exit 1
    fi
  done
}

find_leader_port() {
  for _ in $(seq 1 30); do
    STATUS_JSON="$(curl -fsS -H "X-API-Key: ${API_KEY}" http://localhost:8081/api/v1/cluster/status || true)"
    if echo "$STATUS_JSON" | grep -q '"activeNodeCount":3'; then
      LEADER_ADDR="$(echo "$STATUS_JSON" | sed -n 's/.*"leaderAddress":"\([^"]*\)".*/\1/p')"
      case "$LEADER_ADDR" in
        vault-node-1:8080) echo 8081; return 0 ;;
        vault-node-2:8080) echo 8082; return 0 ;;
        vault-node-3:8080) echo 8083; return 0 ;;
      esac
    fi
    sleep 2
  done
  echo "ERROR: Cluster failed to elect leader with 3 active nodes" >&2
  return 1
}

echo "[1/5] Starting PostgreSQL + 3 Vault nodes + Alert sink..."
mkdir -p secrets
printf "http://%s:9999/alerts" "$SINK_CONTAINER" > secrets/alertmanager_webhook_url.txt
chmod 644 secrets/alertmanager_webhook_url.txt
docker compose up -d postgres vault-node-1 vault-node-2 vault-node-3
wait_healthy
LEADER_PORT="$(find_leader_port)"

INTERNAL_NET="$(docker network ls --format '{{.Name}}' | grep 'vault-internal$' | head -n1)"
if [ -z "$INTERNAL_NET" ]; then
  echo "ERROR: Could not locate compose vault-internal network" >&2
  exit 1
fi

touch "$SINK_FILE"
chmod 666 "$SINK_FILE"
docker run -d --name "$SINK_CONTAINER" --network "$INTERNAL_NET" \
  -v "${SINK_FILE}:/tmp/alerts.jsonl" python:3.12-alpine \
  python -c '
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n).decode("utf-8", "replace")
        with open("/tmp/alerts.jsonl", "a") as f:
            f.write(body + "\n")
        print("RECEIVED_ALERT:", body[:300], flush=True)
        self.send_response(200)
        self.end_headers()
    def log_message(self, *args):
        pass
http.server.HTTPServer(("0.0.0.0", 9999), H).serve_forever()
'

echo "[2/5] Checking new Prometheus health metrics on internal port 8090..."
METRICS_OUT="$(docker run --rm --network "$INTERNAL_NET" alpine:3.20 wget -qO- http://vault-node-1:8090/actuator/prometheus)"
for m in vault_cluster_has_leader vault_storage_disk_usable_bytes vault_storage_disk_total_bytes vault_storage_under_replicated_objects; do
  echo "$METRICS_OUT" | grep -q "^${m}" || { echo "ERROR: Missing metric ${m} on :8090/actuator/prometheus" >&2; exit 1; }
done

echo "[3/5] Running backup -> delete -> restore round-trip test..."
PAYLOAD_IN="${BACKUP_ROOT}/payload.bin"
PAYLOAD_OUT="${BACKUP_ROOT}/restored.bin"
head -c 524288 /dev/urandom > "$PAYLOAD_IN"
EXPECTED_SHA="$(sha256sum "$PAYLOAD_IN" | awk '{print $1}')"

PUT_CODE="$(curl -sS -o /dev/null -w "%{http_code}" -X PUT \
  "http://localhost:${LEADER_PORT}/api/v1/objects?key=ops/backup-check.bin" \
  -H "X-API-Key: ${API_KEY}" \
  -H "Content-Type: application/octet-stream" \
  --data-binary "@${PAYLOAD_IN}")"
[ "$PUT_CODE" -eq 201 ] || { echo "Expected 201 PUT, got ${PUT_CODE}"; exit 1; }

BACKUP_OUT="$(bash scripts/backup_vault.sh "$BACKUP_ROOT/backups" docker-compose.yml)"
SNAP_DIR="$(echo "$BACKUP_OUT" | sed -n 's/^BACKUP_COMPLETE=//p' | tail -n1)"
[ -n "$SNAP_DIR" ] && [ -d "$SNAP_DIR" ] || { echo "ERROR: Backup snapshot dir missing: ${BACKUP_OUT}"; exit 1; }

DEL_CODE="$(curl -sS -o /dev/null -w "%{http_code}" -X DELETE \
  "http://localhost:${LEADER_PORT}/api/v1/objects?key=ops/backup-check.bin" \
  -H "X-API-Key: ${API_KEY}")"
[ "$DEL_CODE" -eq 204 ] || { echo "Expected 204 DELETE, got ${DEL_CODE}"; exit 1; }

GET_DEL="$(curl -sS -o /dev/null -w "%{http_code}" -H "X-API-Key: ${API_KEY}" \
  "http://localhost:8081/api/v1/objects?key=ops/backup-check.bin")"
[ "$GET_DEL" -eq 404 ] || { echo "Expected 404 after delete, got ${GET_DEL}"; exit 1; }

bash scripts/restore_vault.sh "$SNAP_DIR" docker-compose.yml
wait_healthy
curl -fsS -H "X-API-Key: ${API_KEY}" "http://localhost:8081/api/v1/objects?key=ops/backup-check.bin" -o "$PAYLOAD_OUT"
ACTUAL_SHA="$(sha256sum "$PAYLOAD_OUT" | awk '{print $1}')"
[ "$EXPECTED_SHA" = "$ACTUAL_SHA" ] || { echo "ERROR: Restore SHA mismatch ${EXPECTED_SHA} != ${ACTUAL_SHA}"; exit 1; }
echo "Backup and restore round-trip verified (${ACTUAL_SHA})!"

echo "[4/5] Starting Prometheus + Alertmanager and stopping vault-node-3..."
docker compose up -d prometheus alertmanager
for _ in $(seq 1 30); do
  TARGETS="$(curl -fsS http://127.0.0.1:9090/api/v1/targets || true)"
  if [ "$(echo "$TARGETS" | grep -o '"health":"up"' | wc -l)" -eq 3 ]; then
    break
  fi
  sleep 2
done
docker stop vault-node-3

echo "[5/5] Waiting for Alertmanager to deliver VaultNodeDown webhook..."
ALERT_SEEN=0
for _ in $(seq 1 60); do
  if grep -q "VaultNodeDown" "$SINK_FILE" 2>/dev/null; then
    ALERT_SEEN=1
    break
  fi
  sleep 2
done
if [ "$ALERT_SEEN" -ne 1 ]; then
  echo "ERROR: Alertmanager did not deliver VaultNodeDown alert to sink!" >&2
  curl -fsS http://127.0.0.1:9090/api/v1/alerts || true
  curl -fsS http://127.0.0.1:9093/api/v2/alerts || true
  exit 1
fi

echo "[SUCCESS] Prometheus alert rules, Alertmanager webhook delivery, and backup/restore round-trip all passed!"
