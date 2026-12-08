<p align="center">
  <img src="docs/assets/poleaxe-social-preview.png" alt="POLEAXE v1.0.7 - Self-Hosted Offensive Security & Bug Bounty Workbench" width="100%" />
</p>

<h1 align="center">POLEAXE</h1>

<p align="center">
  <strong>Self-Hosted Offensive Security &amp; Bug Bounty Workbench with Fail-Closed Scope Guardrails</strong>
</p>

<p align="center">
  <a href="https://github.com/Fattah-990/POLEAXE/releases"><img src="https://img.shields.io/github/v/release/Fattah-990/POLEAXE?style=flat-square&amp;color=ea580c" alt="Latest Release" /></a>
  <a href="https://github.com/Fattah-990/POLEAXE/actions/workflows/ci.yml"><img src="https://github.com/Fattah-990/POLEAXE/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/license-MIT-1f6feb?style=flat-square" alt="MIT License" />
  <img src="https://img.shields.io/badge/stack-7%20hardened%20containers%20%2B%20s3-b45309?style=flat-square" alt="7 Hardened Containers" />
  <img src="https://img.shields.io/badge/scanners-11%20registered%20adapters-b91c1c?style=flat-square" alt="11 Scanners" />
  <img src="https://img.shields.io/badge/guardrails-fail--closed%20DNS%20%26%20RoE-047857?style=flat-square" alt="Fail-Closed Guardrails" />
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> &bull;
  <a href="#workbench-modules">Workbench Modules</a> &bull;
  <a href="#system-architecture">Architecture</a> &bull;
  <a href="#fail-closed-security--guardrails">Security Guardrails</a> &bull;
  <a href="#11-integrated-scanners--adapters">11 Scanners</a> &bull;
  <a href="#interface-showcase">UI Showcase</a> &bull;
  <a href="#cli-reference">CLI Reference</a> &bull;
  <a href="#configuration--troubleshooting">Configuration</a>
</p>

> [!WARNING]
> **AUTHORIZED SECURITY TESTING ONLY:** POLEAXE is built strictly for authorized penetration testing, bug bounty programs, and defensive security research. Always obtain explicit written permission before scanning or testing any target. The author is not responsible for misuse or unauthorized activity.

---

## What is POLEAXE?

**POLEAXE** is a **production-hardened, self-hosted offensive security control plane** engineered to unify reconnaissance, asset chaining, hunting intelligence, vulnerability scanning, targeted validation, and tamper-evident auditing inside an isolated Docker stack.

Every job runs through **zero-shell argument-array execution (`shell=False`)**, **worker-side fail-closed DNS & scope revalidation**, **controlled egress boundaries (`egress-gateway`)**, **cgroups resource limits**, and a **SHA-256 hash-chained audit trail** - giving security engineers a fast, repeatable workbench without risking accidental out-of-scope traffic.

### At a Glance

| Core Scanners | Container Stack | Execution Safety | Live Telemetry | Accountability | Access & Secrets |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **11 Adapters** (`subfinder, dnsx..dalfox`) | **7 Core + Optional MinIO (`s3`)** | **Fail-Closed DNS & RoE** | **Real-Time SSE Monitor** | **SHA-256 Hash Chain** | **TOTP MFA + AuthVault** |

---

## Table of Contents

* [What's New in v1.0.7](#whats-new-in-v107)
* [Workbench Modules](#workbench-modules)
* [Interface Showcase](#interface-showcase)
* [System Architecture](#system-architecture)
* [Fail-Closed Security & Guardrails](#fail-closed-security--guardrails)
* [11 Integrated Scanners & Adapters](#11-integrated-scanners--adapters)
* [Quick Start](#quick-start)
* [CLI Reference](#cli-reference)
* [Configuration & Troubleshooting](#configuration--troubleshooting)
* [License](#license)

---

## What's New in v1.0.7

- **3-Axis Orthogonal Tactical Engine (`/hunt/tactical-plan`):** Separates findings into *Verified Low/Medium Wins*, *Targeted Validation Probes*, and *Verified Chain Candidates* with `eTLD+1` trust-boundary checks and OAuth anti-self-chaining.
- **Encrypted Recon Provider Vault & `passive_intel` Egress:** Per-operator AEAD-encrypted OSINT API keys (`/settings/recon-providers`) injected via ephemeral `0600` YAML files (cleaned in `finally` and redacted from logs), paired with `passive_intel` egress mode that blocks in-scope targets and internal IPs.
- **Hardened Recon & Scanning Pipeline (`dnsx`, `url_dedup`, `httpx`, `katana`, `nuclei`):** Dangling CNAME & private-IP DNS detection, API-version/parameter-preserving URL deduplication, body-hash clustering with high-value subdomain protection, and 2-tier Nuclei scanning with *low-medium-goldmine* presets.
- **Redis Priority Queues & Per-Host Batch Locks:** Priority routing (`fast_recon`, `validation`, `deep_scan`), crash-safe slot leases, server-side approval gates on `/jobs/batch`, and split L4/L7 job telemetry (`/jobs/{job_id}/telemetry`).
- **Validation Lab, Context-Aware Remediation & Re-Verify Fix:** Structured JSON/line diff replay, two-point negative control (`GET`/`HEAD`), CWE/stack-aware remediation, duplicate-guarded Promote-to-Finding (`409`), and baseline-checked Re-Verify Fix (`/findings/{finding_id}/reverify`).
- **War Room UI & Verification:** Integrated across Hunt, Validation, Findings, Settings, and Monitor pages; verified with **138 automated tests** and **10/10 live production gates**.

## What's New in v1.0.6

* **Real-Time SSE Execution Monitor:** Live Server-Sent Events (SSE) log streaming and redacted command previews directly from isolated non-root Celery workers.
* **Asset Feeder & One-Click Chaining:** Instantly pipe discovered assets between stages via `Load Live URLs (HTTPX)`, `Load Parameterized URLs`, and `Load Subdomains`.
* **Hunt & Intelligence Queue:** Delta-diff surface discovery with `scope_verified` badges, `Run Now` / `Reject` actions, and `Bulk Approve & Run Batched`.
* **AuthVault & HackerOne Scope Importer:** Encrypted storage for authenticated testing profiles (backed by Alembic migrations) alongside structured scope ingestion for bug bounty projects.
* **First-Run Auto-Bootstrap CLI (`scripts/poleaxe`):** Automatically generates `.env` (`chmod 600`) with random cryptographic secrets, blocks unedited `REPLACE_WITH_*` placeholders, detects `sudo` and Compose v1/v2, and transitions the UI into **Create Operator** mode on fresh installs.
* **Light / Dark Mode UI Overhaul:** Complete visual refresh across Dashboard, Reconnaissance, Hunt & Intelligence, Execution Monitor, and Settings & Audit.

---

## Workbench Modules

POLEAXE organizes the offensive security lifecycle into dedicated, interconnected modules inside the Web UI:

1. **Dashboard & Projects / Scope:** Manage multi-engagement workspaces, target boundaries, and active scope contexts.
2. **Reconnaissance:** Run passive OSINT and active discovery (`subfinder`, `amass`, `dnsx`, `gau`, `httpx`, `naabu`, `katana`) with **Safety Presets** and **Preview Command & Validate Scope** before dispatch.
3. **Scanning & Enum:** Launch template-based vulnerability scanning (`nuclei`) and content/endpoint fuzzing (`ffuf`) with strict rate and timeout caps.
4. **Hunt & Intelligence:** Review automated candidate actions from delta diffs and misconfigurations, approve individually, or run batched probes.
5. **Findings & Validation Lab:** Triage findings and run explicitly approved targeted validation (`dalfox`, `sqlmap_limited`).
6. **Repository Center, Evidence Manager & Reports:** Manage repositories (`/data/repositories`), persist local or S3/MinIO evidence (`poleaxe-evidence`), and generate reports.
7. **Execution Monitor:** Inspect redacted command previews, job history, SSE worker output, and fail-closed scope blocks in real time.
8. **Settings & Audit:** Monitor control-plane security posture, configure **RFC 6238 TOTP MFA**, rotate operator passwords, and verify the **SHA-256 Audit Hash Chain**.

---

## Interface Showcase


| Reconnaissance & Asset Chaining | Hunt & Intelligence |
| :---: | :---: |
| ![Reconnaissance](docs/screenshots/recon.png) | ![Hunt & Intelligence](docs/screenshots/hunt.png) |
| *Subfinder, Amass, DNSx, GAU, HTTPx, Naabu, and Katana with one-click Live URL / Subdomain loaders and Passive Safe presets.* | *Delta-diff candidate queue with `In scope` / `scope_verified` indicators and batched execution.* |

| Real-Time SSE Execution Monitor | Settings, TOTP MFA & Audit Chain |
| :---: | :---: |
| ![Execution Monitor](docs/screenshots/monitor.png) | ![Settings & Audit](docs/screenshots/settings.png) |
| *Redacted command previews, live SSE logs, and fail-closed `Worker Scope Engine` DNS blocks.* | *Security posture dashboard, RFC 6238 TOTP MFA, password rotation, and SHA-256 hash-chain verification.* |

---

## System Architecture

POLEAXE isolates ingress, web presentation, control-plane logic, task brokering, non-root scanner execution, outbound egress, and persistence on an internal `control_plane` network:

```mermaid
%%{init: {'flowchart': {'htmlLabels': false, 'padding': 18}}}%%
flowchart TB
    User["Operator Browser"] --> Caddy["Caddy 2.8 Proxy<br/>Ingress :80 / :443"]
    Caddy --> Web["Next.js Web UI<br/>Port :3000"]
    Caddy --> API["FastAPI Control Plane<br/>Port :8000"]

    API --> PG[("PostgreSQL 16<br/>State, AuthVault & Audit")]
    API --> Redis[("Redis 7<br/>Celery & SSE Pub/Sub")]
    API -. "Optional profile: s3" .-> MinIO[("MinIO S3 (Optional)<br/>:9000 API / :9001 UI")]

    Redis <--> Worker["Non-Root Celery Worker<br/>11 Adapters | shell=False"]
    Worker --> ScopeEngine{"Worker Scope Engine<br/>Fail-Closed DNS & RoE"}
    ScopeEngine -- "DNS Fail / Out-of-Scope" --> Blocked["BLOCKED & Logged<br/>Zero Target Traffic"]
    ScopeEngine -- "Verified In-Scope" --> Egress["Egress Gateway<br/>Control :8081"]
    Egress --> Target["Authorized Target"]
```

### Container Topology (`docker-compose.yml`)

| Service | Container / Image | Role & Hardening |
| :--- | :--- | :--- |
| **`caddy`** | `poleaxe-caddy-1` (`caddy:2.8-alpine`) | Reverse proxy handling `:80` / `:443` ingress and routing between Web UI and FastAPI control plane. |
| **`web`** | `poleaxe-web-1` (`poleaxe-web`) | Next.js operator workbench UI (`:3000`) with Light/Dark mode, SSE stream viewer, and adaptive first-run onboarding. |
| **`api`** | `poleaxe-api-1` (`poleaxe-api`) | FastAPI control plane (`:8000`) enforcing auth rate limits, TOTP MFA, Alembic migrations, scope policy, and SHA-256 audit logging. |
| **`worker`** | `poleaxe-worker-1` (`poleaxe-worker`) | Isolated **non-root** Celery worker executing `packages/tool_adapters` via `shell=False` with `WORKER_PIDS_LIMIT=1024`, `WORKER_MEM_LIMIT=2g`, and `WORKER_CPUS=2.0`. |
| **`egress-gateway`** | `poleaxe-egress-gateway-1` (`poleaxe-egress-gateway`) | Controlled outbound gateway (`EGRESS_CONTROL_URL=http://egress-gateway:8081`, `EGRESS_REQUIRED=true`) isolating worker traffic. |
| **`postgres`** | `poleaxe-postgres-1` (`postgres:16-alpine`) | Persistent PostgreSQL 16 database (`:5432`) storing workspaces, scopes, assets, findings, AuthVault profiles, and audit chains. |
| **`redis`** | `poleaxe-redis-1` (`redis:7-alpine`) | Internal Redis 7 broker (`:6379`) powering Celery task dispatch and real-time SSE event pub/sub. |
| **`minio`** *(optional)* | `quay.io/minio/minio:latest` (`profiles: ["s3"]`) | Optional S3-compatible object storage (`:9000` API, `:9001` Console) for `STORAGE_BACKEND=s3` evidence (`poleaxe-evidence`). |

**Persistent Volumes:** `postgres_data`, `poleaxe_storage`, `poleaxe_repos`, `caddy_data`, `caddy_config`, and `minio_data` *(when using profile `s3`)*.

---

## Fail-Closed Security & Guardrails

POLEAXE enforces defense-in-depth at every layer so stale target lists or operator mistakes never trigger out-of-scope scans:

1. **Zero-Shell Binary Invocation (`shell=False`):** Every adapter in `packages/tool_adapters` builds explicit argument arrays and exposes schema, preset, `risk_class`, and `requires_explicit_approval` metadata through `ToolRegistry`.
2. **Fail-Closed Worker Scope & DNS Revalidation:** When `SCOPE_RESOLVE_DNS=true` (default), the worker revalidates scope and DNS before probing. Unresolvable hosts (`[Errno -2] Name or service not known`) or private/internal targets (`ALLOW_PRIVATE_LAB=false`) are immediately **BLOCKED**.
3. **Mandatory Egress & Resource Quotas:** Outbound worker traffic is gated through `egress-gateway` (`EGRESS_REQUIRED=true`), while container limits (`WORKER_PIDS_LIMIT`, `WORKER_MEM_LIMIT`, `WORKER_CPUS`) prevent scanner resource exhaustion.
4. **Automated Cryptographic Secret Hygiene:** On first run, `poleaxe start` creates `.env` with `chmod 600` and generates random hex secrets for `POLEAXE_SECRET_KEY`, `POLEAXE_VAULT_KEY`, `POSTGRES_PASSWORD`, `MINIO_ROOT_PASSWORD`, and `EGRESS_CONTROL_SECRET`. Startup fails closed if any `REPLACE_WITH_*` placeholder remains.
5. **Accountability & Operator Protection:** Features login rate limiting (`5` attempts / `60s`), `ALLOW_PUBLIC_REGISTRATION=false`, **RFC 6238 TOTP MFA**, encrypted **AuthVault**, optional **Webhook Alerting** (`ALERT_MIN_SEVERITY=high`), and a verifiable **SHA-256 hash-chained audit log**.

---

## 11 Integrated Scanners & Adapters

Registered in `packages/tool_adapters/registry.py` (`ToolRegistry`) and executed inside the isolated non-root worker:

| Tool Key | Binary | Category | License | Guardrails & Role |
| :--- | :--- | :--- | :---: | :--- |
| **`subfinder`** | `subfinder` | Reconnaissance | `MIT` | Passive subdomain enumeration; supports `Passive Safe` wildcard mode with zero active target traffic. |
| **`amass`** | `amass` | Reconnaissance | `Apache-2.0` | In-depth passive OSINT & DNS attack-surface mapping within `PASSIVE_WILDCARD_TOOLS`. |
| **`dnsx`** | `dnsx` | Reconnaissance | `MIT` | Public-resolver DNS probing (`1.1.1.1`/`8.8.8.8`/`9.9.9.9`), dangling CNAME takeover detection, and private-IP exposure checks. |
| **`gau`** | `gau` | Reconnaissance | `MIT` | Passive historical URL discovery from Wayback Machine, Common Crawl, AlienVault OTX, and URLScan. |
| **`httpx`** | `httpx` | Reconnaissance | `MIT` | Live HTTP probing (`-title`, `-tech-detect`, `-status-code`) with rate limits and fail-closed DNS checks. |
| **`naabu`** | `naabu` | Reconnaissance | `MIT` | TCP Connect (`-sT`) port discovery hardened for non-root containers without raw sockets. |
| **`katana`** | `katana` | Reconnaissance | `MIT` | Next-generation web crawling and spidering with strict depth, scope, RoE header, and rate guardrails. |
| **`nuclei`** | `nuclei` | Scanning | `MIT` | Template-based vulnerability detection with controlled concurrency, timeouts, and scope enforcement. |
| **`ffuf`** | `ffuf` | Scanning | `MIT` | Rate-limited web content, directory, and parameter fuzzing restricted to authorized targets. |
| **`dalfox`** | `dalfox` | Validation | `MIT` | Parameterized XSS validation adapter integrated with `Load Parameterized URLs` chaining. |
| **`sqlmap_limited`** | `sqlmap` | Validation | `GPL-2.0` | Guardrailed SQL injection validation requiring explicit operator approval and strict RoE boundaries. |

---

## Quick Start

### Prerequisites

* Linux (Kali, Ubuntu, Debian, or Parrot recommended) or WSL2
* **Docker Engine** & **Docker Compose** (v2 `docker compose` or v1 `docker-compose`)
* **Git**
* **Hardware:** Minimum **4 GB RAM**, **2 vCPU**, and **10 GB free disk space** (**8 GB RAM** recommended for concurrent `amass`, `katana`, and `nuclei` workloads)

### Install & Launch

```bash
git clone https://github.com/Fattah-990/POLEAXE.git
cd POLEAXE
sudo ln -sf "$(pwd)/scripts/poleaxe" /usr/local/bin/poleaxe
poleaxe start
```

1. **Auto-Bootstrap:** On first run, `poleaxe start` copies `.env.example` -> `.env` (`chmod 600`) and populates random cryptographic secrets for `POLEAXE_SECRET_KEY`, `POLEAXE_VAULT_KEY`, `POSTGRES_PASSWORD`, `MINIO_ROOT_PASSWORD`, and `EGRESS_CONTROL_SECRET`.
2. **Health Check Wait:** Docker Compose starts all **7 core containers** using `up -d --wait` until every service reports `Healthy` and prints `[OK] UI active at http://localhost`.
3. **Create First Operator:** Open **`http://localhost`** in your browser - POLEAXE automatically opens the **First-Run Bootstrap (Create Operator)** screen for initial account creation.

*(To enable the optional MinIO S3 evidence backend, set `STORAGE_BACKEND=s3` in `.env` and run `sudo docker compose --profile s3 up -d --wait`.)*

> [!TIP]
> **Local HTTP / LAN Access:** If testing over plain `http://localhost` or a LAN IP and your browser rejects session cookies, set `COOKIE_SECURE=false` in `.env` and run `poleaxe restart`.

### First Scan Workflow (60 Seconds)

1. **Create Project & Scope:** Open **Projects & Scope**, add authorized target domains/CIDRs, and confirm Rules of Engagement.
2. **Run Passive Recon:** Open **Reconnaissance (`/recon`)**, pick `subfinder` with the **Passive Safe** preset, click **Preview Command & Validate Scope**, then dispatch.
3. **Chain & Triage:** Load discovered assets into `httpx` via one-click **Load Subdomains**, then review and approve candidates in **Hunt & Intelligence (`/hunt`)**.
4. **Monitor & Audit:** Track live worker output in **Execution Monitor (`/monitor`)** and verify log integrity via **Settings & Audit (`/settings`)**.

### Upgrading & Clean Reset

```bash
# Pull latest updates and rebuild containers (preserves database & evidence volumes)
# Omit sudo if your Linux user is already in the docker group
git pull origin master && sudo docker compose up -d --build

# Full clean reset (WARNING: permanently deletes database, repos, and evidence volumes)
sudo docker compose down -v
```

---

## CLI Reference

The `poleaxe` CLI (`/usr/local/bin/poleaxe` -> `scripts/poleaxe`) resolves its repository path via `readlink -f`, auto-detects `sudo`, and supports both `docker compose` and `docker-compose`:

| Command | Alias | Description |
| :--- | :--- | :--- |
| `poleaxe start` | `up` | Runs `ensure_env()` (auto-bootstraps `.env` on first run, blocks `REPLACE_WITH_*`) and executes `docker compose up -d --wait`. |
| `poleaxe stop` | `down` | Cleanly stops all running containers via `docker compose stop` without deleting persistent volumes. |
| `poleaxe restart` | - | Restarts all stack services (`docker compose restart`). |
| `poleaxe status` | `ps` | Displays live container health status and exposed ports (`docker compose ps`). |
| `poleaxe logs [service]` | - | Tails the last 50 log lines live (`docker compose logs -f --tail=50`, e.g., `poleaxe logs worker` or `poleaxe logs api`). |
| `poleaxe test` | - | Runs the full backend verification suite inside the `api` container (`pytest /app/apps/api/tests -q`). |
| `poleaxe version` | `-v`, `--version` | Displays the POLEAXE ASCII banner and active Git release tag (e.g., `v1.0.7`). |

---

## Configuration & Troubleshooting

<details>
<summary><strong>Environment Variables Reference (.env.example)</strong></summary>

| Group | Variables & Defaults | Purpose |
| :--- | :--- | :--- |
| **Core & Ingress** | `POLEAXE_DOMAIN=:80`, `ENVIRONMENT=production`, `POLEAXE_SECRET_KEY`, `POLEAXE_VAULT_KEY`, `TRUSTED_PROXY_CIDRS`, `CORS_ORIGINS` | Domain binding, production posture, cryptographic signing key, and proxy/CORS trust boundaries. |
| **Auth & Rate Limit** | `COOKIE_SECURE=true`, `ALLOW_PUBLIC_REGISTRATION=false`, `AUTH_RATE_LIMIT_MAX_ATTEMPTS=5`, `AUTH_RATE_LIMIT_WINDOW_SECONDS=60`, `DEFAULT_ADMIN_EMAIL=operator@poleaxe.local`, `DEFAULT_ADMIN_PASSWORD=` | Session cookie security (set `COOKIE_SECURE=false` for local HTTP `http://localhost` if needed), login brute-force throttling, and operator bootstrap settings. |
| **Database** | `POSTGRES_DB=poleaxe`, `POSTGRES_USER=poleaxe`, `POSTGRES_PASSWORD` | PostgreSQL 16 credentials (password auto-generated on first run). |
| **Evidence Storage** | `STORAGE_BACKEND=local`, `S3_BUCKET=poleaxe-evidence`, `MINIO_ROOT_USER=poleaxe_s3`, `MINIO_ROOT_PASSWORD` | Switch between local disk storage and MinIO S3 (`profiles: ["s3"]`). |
| **Scope & Egress** | `EXECUTION_MODE=celery`, `SCOPE_RESOLVE_DNS=true`, `ALLOW_PRIVATE_LAB=false`, `ALLOWED_LAB_CIDRS=`, `EGRESS_REQUIRED=true`, `EGRESS_CONTROL_SECRET`, `TARGET_CHUNK_SIZE=` | Fail-closed DNS resolution, private/lab CIDR guardrails, mandatory egress gateway authentication, and target chunking. |
| **Worker Limits & Scaling** | `WORKER_PIDS_LIMIT=1024`, `WORKER_MEM_LIMIT=2g`, `WORKER_CPUS=2.0`, `WORKER_CONCURRENCY=3`, `WORKER_MAX_DEEP_SLOTS=2`, `WORKER_MAX_NUCLEI_SLOTS=1`, `BATCH_MAX_VALIDATION_TARGETS=10`, `BATCH_MAX_FFUF_TARGETS=15` | Hard cgroup limits, Redis priority slot reservations, and server-side batch fan-out caps. |
| **Webhook Alerting** | `ALERT_WEBHOOK_URL=`, `ALERT_MIN_SEVERITY=high`, `ALERT_ON_NEW_ASSETS=false` | Outbound notifications for high-severity findings or newly discovered assets. |

</details>

<details>
<summary><strong>Fail-Closed DNS Blocks in Execution Monitor</strong></summary>

If **Execution Monitor** logs:

```text
[002] BLOCKED by Worker Scope Engine: DNS resolution failed (fail-closed): [Errno -2] Name or service not known
```

This is expected fail-closed protection when `SCOPE_RESOLVE_DNS=true` and one or more targets in a batch do not have valid DNS records (NXDOMAIN). Verify DNS directly inside the worker container:

```bash
sudo docker compose exec -T worker getent hosts <target-domain>
```

Reject or filter dead subdomains in **Hunt & Intelligence** before running batched active probes.

</details>

<details>
<summary><strong>PostgreSQL Password Sync After Rotating .env</strong></summary>

If you updated `POSTGRES_PASSWORD` in `.env` while keeping an existing local `postgres_data` volume, synchronize the PostgreSQL role password with `.env`:

```bash
cd ~/POLEAXE && set -a && . ./.env && set +a && \
sudo docker compose exec -T postgres psql -U "$POSTGRES_USER" -d postgres \
  -c "ALTER USER \"$POSTGRES_USER\" WITH PASSWORD '$POSTGRES_PASSWORD';" && \
poleaxe start
```

</details>

---

## License

This project is licensed under the **MIT License** - see the [LICENSE](LICENSE) file for details.

Copyright &copy; 2026 **Fattah**
