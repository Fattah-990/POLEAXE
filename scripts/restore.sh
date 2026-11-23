#!/usr/bin/env bash
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 <path/to/poleaxe_db_YYYYMMDD_HHMMSSZ.sql.gz>"
  exit 1
fi

BACKUP_FILE="$1"
if [ ! -f "$BACKUP_FILE" ]; then
  echo "[!] Backup file not found: $BACKUP_FILE"
  exit 1
fi

source .env
echo "[*] Restoring PostgreSQL database from $BACKUP_FILE..."
gunzip -c "$BACKUP_FILE" | docker compose exec -T postgres psql -U "${POSTGRES_USER:-poleaxe}" -d "${POSTGRES_DB:-poleaxe}"
echo "[*] Running Alembic migrations to ensure schema consistency..."
docker compose exec -T api alembic -c /app/apps/api/alembic.ini upgrade head
echo "[+] Restore complete."
