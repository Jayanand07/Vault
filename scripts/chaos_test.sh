#!/usr/bin/env bash
set -euo pipefail
# Vault Chaos Test Script (prefer scripts/chaos_compose_leader_kill.py for automated CI verification)
API_KEY="${VAULT_API_KEY:?Set VAULT_API_KEY before running chaos_test.sh}"
EXPECTED="This is a chaos engineering test."

echo "Starting Vault Chaos Test..."

curl -fsS -L -X PUT "http://localhost:8081/api/v1/objects?key=chaos/chaos-test.txt" \
  -H "X-API-Key: ${API_KEY}" \
  -H "X-Vault-Durability: CRITICAL" \
  -H "Content-Type: application/octet-stream" \
  --data-binary "${EXPECTED}" > /dev/null

ACTUAL="$(curl -fsS -H "X-API-Key: ${API_KEY}" "http://localhost:8081/api/v1/objects?key=chaos/chaos-test.txt")"
[[ "${ACTUAL}" == "${EXPECTED}" ]] || { echo "Pre-kill payload mismatch"; exit 1; }

LEADER_ADDR="$(curl -fsS -H "X-API-Key: ${API_KEY}" http://localhost:8081/api/v1/cluster/leader | python3 -c 'import json,sys; print(json.load(sys.stdin)["leaderAddress"])')"
LEADER="${LEADER_ADDR%%:*}"
[[ -n "${LEADER}" && "${LEADER}" =~ ^vault-node-[0-9]+$ ]] || { echo "Unexpected leader container: ${LEADER_ADDR}"; exit 1; }
echo "Killing leader container: ${LEADER}"
docker kill "${LEADER}" > /dev/null

trap 'docker start "${LEADER}" > /dev/null || true' EXIT
sleep 15

VERIFIED=0
for port in 8081 8082 8083; do
  if BODY="$(curl -fsS --max-time 5 -H "X-API-Key: ${API_KEY}" "http://localhost:${port}/api/v1/objects?key=chaos/chaos-test.txt" 2>/dev/null)"; then
    if [[ "${BODY}" == "${EXPECTED}" ]]; then
      VERIFIED=1
      break
    fi
  fi
done
[[ "${VERIFIED}" -eq 1 ]] || { echo "FAIL: object not readable with matching payload after leader kill"; exit 1; }

docker start "${LEADER}" > /dev/null
trap - EXIT
sleep 10
echo "Cluster status:"
curl -fsS -H "X-API-Key: ${API_KEY}" http://localhost:8081/api/v1/cluster/status
echo -e "\nChaos Test Passed."
