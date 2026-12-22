#!/usr/bin/env bash
set -euo pipefail
# Vault Sequential Benchmark Script (for latency percentiles & integrity checks, use scripts/benchmark.py)
API_KEY="${VAULT_API_KEY:?Set VAULT_API_KEY before running benchmark.sh}"
ENDPOINT="${VAULT_ENDPOINT:-http://localhost:8081}"
TMP_FILE="$(mktemp)"
cleanup() {
  rm -f "${TMP_FILE}"
  for i in $(seq 1 100); do
    curl -fsS -X DELETE -H "X-API-Key: ${API_KEY}" "${ENDPOINT}/api/v1/objects?key=bench/sh-test-${i}.dat" >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT

dd if=/dev/urandom of="${TMP_FILE}" bs=1M count=1 2>/dev/null

START_TIME=$(date +%s)
for i in $(seq 1 100); do
  curl -fsS -X PUT "${ENDPOINT}/api/v1/objects?key=bench/sh-test-${i}.dat" \
    -H "X-API-Key: ${API_KEY}" \
    -H "X-Vault-Durability: STANDARD" \
    -H "Content-Type: application/octet-stream" \
    --data-binary "@${TMP_FILE}" > /dev/null
done
END_TIME=$(date +%s)
DURATION=$((END_TIME - START_TIME))
echo "Sequential write 100x 1MB completed in ${DURATION}s."

START_TIME=$(date +%s)
for i in $(seq 1 100); do
  curl -fsS -H "X-API-Key: ${API_KEY}" "${ENDPOINT}/api/v1/objects?key=bench/sh-test-${i}.dat" > /dev/null
done
END_TIME=$(date +%s)
DURATION=$((END_TIME - START_TIME))
echo "Sequential read 100x 1MB completed in ${DURATION}s."
echo "Benchmark Complete."
