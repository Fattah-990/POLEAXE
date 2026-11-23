#!/usr/bin/env bash
set -euo pipefail

# Sync curated offensive security repositories into the Docker volume or local directory
REPO_DIR="${1:-/data/repositories}"
mkdir -p "$REPO_DIR"

sync_repo() {
  local name="$1"
  local url="$2"
  if [ -d "$REPO_DIR/$name/.git" ]; then
    echo "[*] Updating $name..."
    git -C "$REPO_DIR/$name" pull --ff-only --depth 1
  else
    echo "[*] Cloning $name (shallow clone)..."
    git clone --depth 1 "$url" "$REPO_DIR/$name"
  fi
}

sync_repo "SecLists" "https://github.com/danielmiessler/SecLists.git"
sync_repo "PayloadsAllTheThings" "https://github.com/swisskyrepo/PayloadsAllTheThings.git"
sync_repo "nuclei-templates" "https://github.com/projectdiscovery/nuclei-templates.git"

echo "[+] All curated POLEAXE repositories synced into $REPO_DIR"
