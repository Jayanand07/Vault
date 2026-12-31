#!/usr/bin/env bash
set -euo pipefail

# Creates a coordinated backup of Vault PostgreSQL metadata and all 3 node data directories,
# accompanied by a SHA-256 manifest. Run nightly to an OFF-DISK or cloud-synced directory.
#
# Usage: scripts/backup_vault.sh <backup-dir> [compose-file]

BACKUP_DIR="${1:-}"
COMPOSE_FILE="${2:-docker-compose.yml}"

if [ -z "$BACKUP_DIR" ]; then
  echo "Usage: $0 <backup-dir> [compose-file]" >&2
  exit 1
fi

mkdir -p "$BACKUP_DIR"
BACKUP_DIR="$(cd "$BACKUP_DIR" && pwd)"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DEST="${BACKUP_DIR}/vault-backup-${TIMESTAMP}"
mkdir -p "$DEST"

echo "[1/4] Dumping PostgreSQL metadata from vault-postgres..."
docker exec vault-postgres pg_dump -U vault -d vault -Fc > "${DEST}/postgres.dump"

echo "[2/4] Archiving node data directories..."
for node in vault-node-1 vault-node-2 vault-node-3; do
  docker run --rm --volumes-from "$node" -v "${DEST}:/backup" alpine:3.20 \
    tar -czf "/backup/${node}.tar.gz" -C /data/vault .
done

echo "[3/4] Writing backup metadata and manifest.sha256..."
cat > "${DEST}/metadata.txt" <<EOF
timestamp=${TIMESTAMP}
compose_file=${COMPOSE_FILE}
EOF

(
  cd "$DEST"
  sha256sum postgres.dump vault-node-1.tar.gz vault-node-2.tar.gz vault-node-3.tar.gz metadata.txt > manifest.sha256
)

echo "[4/4] Verifying archive readability and manifest..."
(
  cd "$DEST"
  sha256sum -c manifest.sha256
  tar -tzf vault-node-1.tar.gz >/dev/null
  tar -tzf vault-node-2.tar.gz >/dev/null
  tar -tzf vault-node-3.tar.gz >/dev/null
)

echo "BACKUP_COMPLETE=${DEST}"
