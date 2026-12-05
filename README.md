<div align="center">

# POLEAXE

**Self-Hosted Offensive Security & Bug Hunting Workbench**

*Find. Analyze. Fix.*

[![Version](https://img.shields.io/badge/version-v1.0.6-ea580c?style=for-the-badge)](https://github.com/Fattah-990/POLEAXE/releases/tag/v1.0.6)
[![Frontend](https://img.shields.io/badge/Next.js-15-111827?style=for-the-badge)](https://nextjs.org/)
[![Backend](https://img.shields.io/badge/Python-3.12%20%7C%20FastAPI-0f766e?style=for-the-badge)](https://fastapi.tiangolo.com/)
[![Runtime](https://img.shields.io/badge/Docker-Compose-2563eb?style=for-the-badge)](https://docs.docker.com/compose/)

<br />

<img src="docs/assets/poleaxe-social-preview.png" alt="POLEAXE v1.0.6 Social Preview Banner" width="880" />

</div>

---

## Overview

**POLEAXE** is a self-hosted, project-centric offensive security and bug hunting workbench built for authorized security assessments. It combines fail-closed scope enforcement, reconnaissance and asset discovery, candidate triage and approval workflows, isolated job execution, evidence management, and a tamper-evident audit trail inside a single workbench.

### Key Capabilities

* **Project & Scope Governance:** Manage targets, authorization confirmations, and scope policies per engagement so out-of-scope targets are blocked before jobs run.
* **Reconnaissance & Discovery:** Run Subfinder, OWASP Amass, HTTPX, Naabu, GAU, and Katana via schema-validated forms with live command previews.
* **Hunt Mode & Intelligence Triage:** Correlate discovered assets/candidates, filter by severity, risk class, and scope status, and perform individual or batch approvals.
* **Validation & Evidence Management:** Track validation steps and store evidence artifacts with integrity verification.
* **Execution Monitor & Auditability:** Stream worker logs in real time, inspect job history, configure TOTP MFA, and verify the SHA-256 hash-chained audit log.

---

## Architecture & Security Design

| Layer / Mechanism | Responsibility | Key Safeguards |
| :--- | :--- | :--- |
| **Web Control Plane** | Operator UI (`Next.js 15`) for projects, scope, scanning, triage, monitor, reports, and settings | Role/session handling & TOTP MFA support |
| **API & Orchestration** | Core backend (`Python 3.12` / `FastAPI`) & task queue (`Celery`) | Explicit approval gates & sanitized error responses |
| **Isolated Workers** | Executes scanner binaries and workflows asynchronously | `shell=False` argument arrays, DNS pinning, private IP blocking |
| **Persistence & Audit** | Database storage, repository/evidence paths, and audit trail | Path containment (`realpath` boundary checks) & SHA-256 audit chain |

---

## Supported Tools & Execution Matrix

| Category | Tools / Modules | Notes |
| :--- | :--- | :--- |
| **Reconnaissance** | Subfinder, OWASP Amass, HTTPX, Naabu, GAU, Katana | Passive & active discovery presets, concurrency & runtime limits |
| **Hunt & Triage** | Candidate correlation, severity/risk filters, bulk approve/reject | Respects project status and scope validation |
| **Validation & Reporting** | Validation Lab, Evidence Manager, Reports | Structured findings & evidence tracking |
| **Governance & Security** | Settings & Audit, TOTP MFA (RFC 6238), Password rotation | Hash-chained audit events (`Verify SHA-256 Hash Chain`) |

---

## Interface Showcase

### Reconnaissance & Asset Discovery
Select an active project scope context, configure targets, concurrency threads, max runtime, and safety presets, preview the command, and dispatch jobs to workers.

![POLEAXE Reconnaissance](docs/screenshots/recon.png)

### Hunt Mode & Intelligence Workbench
Review hunt candidates and intelligence clusters, filter by severity, risk class, or scope status, and approve or run selected items.

![POLEAXE Hunt and Intelligence](docs/screenshots/hunt.png)

### Execution Monitor & Live Stream
Monitor queued and completed jobs, inspect the redacted command preview, and follow live worker output.

![POLEAXE Execution Monitor](docs/screenshots/monitor.png)

### Settings, TOTP MFA & Audit Log
Check version and runtime posture (`v1.0.6`, `celery`, DNS scope validation), enable TOTP multi-factor authentication, rotate operator credentials, and verify the SHA-256 audit chain.

![POLEAXE Settings and Audit](docs/screenshots/settings.png)

---

## Prerequisites

* **OS:** Linux (e.g., Debian/Ubuntu/Kali) with `git` installed.
* **Container Runtime:** Docker Engine and Docker Compose plugin.
* **Hardware:** Sufficient CPU, RAM, and disk space for container images, scanner runs, and stored evidence/repositories (adjust concurrency and `Max Runtime` based on your host specs).

---

## Getting Started

### 1. Clone the Repository

```bash
git clone https://github.com/Fattah-990/POLEAXE.git
cd POLEAXE
```

### 2. Configure Environment & Start Services

Review your environment/compose configuration before starting services, then start the workbench and run tests using your CLI/Compose setup:

```bash
poleaxe start
poleaxe test
```

*(If you manage containers directly with Docker Compose, inspect your `docker-compose*.yml` files in the repository root and bring up the stack with `docker compose up -d --build`.)*

### 3. Typical Operator Workflow

1. **Create a Project & Define Scope:** Set up a project, configure authorized targets/domains, and confirm authorization.
2. **Run Reconnaissance:** Use **Reconnaissance** to discover subdomains, live HTTP endpoints, open ports, historical URLs, or crawled paths.
3. **Triage in Hunt & Intelligence:** Filter candidates, review scope/risk tags, and approve items for execution.
4. **Monitor & Verify:** Watch job progress in **Execution Monitor**, inspect findings/evidence, and check **Settings & Audit** (including TOTP MFA and SHA-256 audit log verification).

---

## Troubleshooting & Operational Notes

* **Target blocked by scope policy:** Verify that the target/host is inside the active project's authorized scope and that authorization is confirmed.
* **Jobs stuck or failing in worker:** Check **Execution Monitor** logs and inspect container/worker status (`docker compose ps` and `docker compose logs`).
* **Production hardening:** Review security settings in **Settings & Audit** (such as enabling TOTP MFA, rotating default credentials, and ensuring secure cookie/TLS settings match your deployment).

---

## Responsible & Authorized Use

POLEAXE is designed strictly for authorized security testing, bug bounty programs with explicit permission, and defensive/offensive security research in permitted environments. You are solely responsible for ensuring your usage complies with applicable laws and program rules.
