# POLEAXE — Unified Offensive Security Workbench (v1.0.6)

**POLEAXE** is a production-ready, cloud-first, project-centric web platform for managing authorized penetration testing and bug bounty workflows end-to-end — from Scope definition and Reconnaissance through Scanning, Vulnerability Mapping, Controlled PoC Validation, SHA-256 Evidence Management, and Executive/Technical Reporting.

## Architecture Overview
- **Frontend (`apps/web`)**: Next.js 14 (TypeScript), Tailwind CSS, Lucide Icons, editorial security operations UI (Navy & Burnt Orange with Dark/Light modes).
- **Control Plane API (`apps/api`)**: Python 3.12 + FastAPI, SQLAlchemy 2.0 + PostgreSQL 16, PBKDF2-SHA256 + JWT HttpOnly sessions, ownership-checked endpoints (IDOR-safe), immutable Audit Log.
- **Fail-Closed Scope Engine (`packages/scope_engine`)**: Strict exclusion precedence (`admin.example.test` overrides `*.example.test`), domain label boundaries, IPv4/IPv6 CIDR validation, DNS revalidation, and SSRF protection blocking loopback, private RFC1918, link-local, IPv4-mapped IPv6, and cloud metadata (`169.254.169.254`).
- **Tool Adapter Layer (`packages/tool_adapters`)**: Standardized `ToolAdapter` contract executing real binaries (`subfinder`, `amass`, `katana`, `nuclei`, `ffuf`, `sqlmap` limited validation) strictly via `subprocess.Popen(..., shell=False)` argument arrays — zero arbitrary shell execution.
- **Hardened Execution Plane (`workers/execution`)**: Isolated Celery Linux worker container running as non-root (`uid 10001`), `cap_drop: ALL`, `no-new-privileges`, configurable memory/CPU/PID caps, automatic target chunking with incremental DB persistence, and automatic secret redaction.
- **Egress Gateway (`apps/egress`)**: Per-job policy-enforced forward proxy (`HTTP_PROXY`/`HTTPS_PROXY`) providing DNS pinning, SSRF/private IP/cloud metadata blocking, per-host rate limiting, and emergency socket teardown on job cancellation.
- **Hunt Mode & Intelligence Workbench (`/hunt`)**: Candidate prioritization (`In Scope` & risk-ranked), persistent approval/rejection workflow with optional `Approve & Run` Celery dispatch, intelligence clustering, and scope-aware coverage matrix.
- **Repository Center**: Version-pinned read-only browser & sync manager for `SecLists`, `PayloadsAllTheThings`, and `nuclei-templates`.
- **Evidence & Reports**: Private S3-compatible MinIO object storage with SHA-256 integrity verification, automated secret redaction, and multi-format report exports (**PDF, HTML, Markdown, JSON, CSV**).

## Quick Production Hosting (VPS / Cloud Server)

Requirements: Ubuntu/Debian/Kali VPS (recommended 4 vCPU, 8 GB RAM, 100 GB SSD) with Docker Engine & Docker Compose v2.

```bash
# 1. Clone and enter directory
git clone https://github.com/Fattah-990/POLEAXE.git && cd POLEAXE

# 2. Configure domain & credentials (optional: deploy.sh auto-generates secrets if .env is absent)
cp .env.example .env
nano .env
# Set POLEAXE_DOMAIN=poleaxe.yourdomain.com and COOKIE_SECURE=true for automatic Let's Encrypt HTTPS

# 3. Launch full stack
chmod +x scripts/*.sh
./scripts/deploy.sh
```

## First-Time Operator Login
- **Bootstrap Registration (Default):** Leave `DEFAULT_ADMIN_PASSWORD` empty in `.env`. On first launch, `/login` opens a one-time **Create Operator** tab while the database has zero users.
- **Pre-seeded Operator:** Set a unique >=12-character `DEFAULT_ADMIN_PASSWORD` in `.env` before starting; sign in with `DEFAULT_ADMIN_EMAIL` (default `operator@poleaxe.local`), then remove or rotate the password from `.env`.
- **Local HTTP vs Production HTTPS:** Keep `COOKIE_SECURE=true` behind HTTPS. Set `COOKIE_SECURE=false` only when testing locally over plain `http://localhost`.

## Syncing Curated Repositories (SecLists, PayloadsAllTheThings, Nuclei-Templates)
Either click **Clone Repository** directly in the **Repository Center** GUI, or run inside the API container:
```bash
docker compose exec api bash -c "
  git clone --depth 1 https://github.com/danielmiessler/SecLists.git /data/repositories/SecLists &&
  git clone --depth 1 https://github.com/swisskyrepo/PayloadsAllTheThings.git /data/repositories/PayloadsAllTheThings &&
  git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates.git /data/repositories/nuclei-templates
"
```

## Bug Bounty & Security Reporting
The **Report Builder** (`/reports`) supports both standard technical reports (`PDF`, `HTML`, `Markdown`, `JSON`, `CSV`) and **Bug Bounty Submission** Markdown templates (`HackerOne`, `Bugcrowd`, `Intigriti`) with SHA-256 evidence references and scope rules. Optional webhook alerts (`ALERT_WEBHOOK_URL`) can also notify Discord, Slack, or custom endpoints on high/critical findings.

## Running Security & Unit Tests
Inside the API container (with all runtime and reporting dependencies installed):
```bash
docker compose exec api python3 -m pytest /app/apps/api/tests -q
```

## Legal & Ethical Notice
POLEAXE is strictly designed for **authorized** security assessments and bug bounty programs operating within documented Rules of Engagement. Defining a target inside POLEAXE does not constitute legal permission.
