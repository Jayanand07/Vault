#!/usr/bin/env bash
set -euo pipefail

# Restores a Vault cluster backup created by scripts/backup_vault.sh.
# Verifies manifest.sha256 BEFORE modifying PostgreSQL or any node data directory.
#
# Usage: scripts/restore_vault.sh <backup-snapshot-dir> [compose-file]

SNAP_DIR="${1:-}"
COMPOSE_FILE="${2:-docker-compose.yml}"

if [ -z "$SNAP_DIR" ] || [ ! -d "$SNAP_DIR" ]; then
  echo "Usage: $0 <backup-snapshot-dir> [compose-file]" >&2
  exit 1
fi
SNAP_DIR="$(cd "$SNAP_DIR" && pwd)"

echo "[1/5] Verifying backup integrity against manifest.sha256..."
(
  cd "$SNAP_DIR"
  sha256sum -c manifest.sha256
)

echo "[2/5] Stopping Vault nodes (leaving PostgreSQL running for restore)..."
docker compose -f "$COMPOSE_FILE" stop vault-node-1 vault-node-2 vault-node-3

echo "[3/5] Restoring PostgreSQL database from postgres.dump..."
docker exec -i vault-postgres pg_restore -U vault -d vault --clean --if-exists --no-owner < "${SNAP_DIR}/postgres.dump"

echo "[4/5] Restoring node data directories (preserving UID/GID 10001:10001)..."
for node in vault-node-1 vault-node-2 vault-node-3; do
  docker run --rm --volumes-from "$node" -v "${SNAP_DIR}:/backup:ro" alpine:3.20 \
    sh -c "rm -rf /data/vault/* && tar -xzf /backup/${node}.tar.gz -C /data/vault && chown -R 10001:10001 /data/vault"
done

echo "[5/5] Starting Vault nodes..."
docker compose -f "$COMPOSE_FILE" start vault-node-1 vault-node-2 vault-node-3
echo "RESTORE_COMPLETE=${SNAP_DIR}"
