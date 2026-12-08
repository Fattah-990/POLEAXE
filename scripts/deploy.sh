#!/usr/bin/env bash
set -euo pipefail

echo "=================================================="
echo "  POLEAXE Unified Offensive Security Workbench"
echo "  v1.0.7 Hardened Deployment Script"
echo "=================================================="

if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker not found. Install Docker Engine & Docker Compose plugin first."
  exit 1
fi

if [ ! -f ".env" ]; then
  echo "[*] Creating .env from .env.example with auto-generated secrets..."
  cp .env.example .env
  RAND_SECRET=$(openssl rand -hex 32)
  RAND_VAULT=$(openssl rand -hex 32)
  RAND_EGRESS=$(openssl rand -hex 32)
  RAND_DB=$(openssl rand -hex 16)
  RAND_S3=$(openssl rand -hex 16)
  sed -i "s|^POLEAXE_SECRET_KEY=REPLACE_WITH_64_CHAR_RANDOM_HEX_SECRET|POLEAXE_SECRET_KEY=${RAND_SECRET}|" .env
  sed -i "s|^POLEAXE_VAULT_KEY=REPLACE_WITH_64_CHAR_RANDOM_HEX_SECRET|POLEAXE_VAULT_KEY=${RAND_VAULT}|" .env
  sed -i "s|^EGRESS_CONTROL_SECRET=REPLACE_WITH_64_CHAR_RANDOM_HEX_SECRET|EGRESS_CONTROL_SECRET=${RAND_EGRESS}|" .env
  sed -i "s|REPLACE_WITH_STRONG_DB_PASSWORD|${RAND_DB}|g" .env
  sed -i "s|REPLACE_WITH_STRONG_S3_PASSWORD|${RAND_S3}|g" .env
  chmod 600 .env
  echo "[+] Generated secure .env file (DEFAULT_ADMIN_PASSWORD left empty for secure first-run bootstrap registration)."
fi

echo "[*] Building and launching POLEAXE v1.0.7 containers..."
docker compose up -d --build

echo "[*] Waiting for Control Plane API health..."
sleep 6
docker compose ps

echo ""
echo "[+] POLEAXE v1.0.7 is live!"
echo "    Web Workbench : http://localhost (or https://<YOUR_DOMAIN>)"
echo "    API Health    : http://localhost/health"
echo "    First Login   : Open /login to create the initial operator account (bootstrap mode) and enable TOTP MFA."
