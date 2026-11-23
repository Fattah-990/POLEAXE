#!/usr/bin/env bash
set -euo pipefail

BACKUP_DIR="${1:-./backups}"
TS=$(date -u +"%Y%m%d_%H%M%SZ")
mkdir -p "$BACKUP_DIR"

source .env
echo "[*] Dumping PostgreSQL database..."
docker compose exec -T postgres pg_dump -U "${POSTGRES_USER:-poleaxe}" "${POSTGRES_DB:-poleaxe}" | gzip > "${BACKUP_DIR}/poleaxe_db_${TS}.sql.gz"
echo "[+] Database backup created: ${BACKUP_DIR}/poleaxe_db_${TS}.sql.gz"
