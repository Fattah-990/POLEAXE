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

**POLEAXE** is a self-hosted offensive security and bug hunting workbench designed for authorized security assessments, combining scope enforcement, reconnaissance, candidate triage, evidence tracking, and auditability inside a containerized control plane.

### Core Security & Architecture Pillars

* **Fail-Closed Scope & Policy Guardrails:** Enforces scope validation with DNS pinning, private IP blocking, disabled redirects, and human-in-the-loop approvals before execution.
* **Containerized Control Plane:** Runs across containerized services (`Next.js 15` web interface, `Python / FastAPI` API, background workers, and database storage) with non-root execution boundaries.
* **Controlled Execution (`shell=False`):** Executes scanners and security tools via explicit argument lists rather than shell command strings.
* **SHA-256 Audit Chain:** Records operator actions, job lifecycles, and integrity hashes in an audit trail.

---

## Supported Tools & Workflow Matrix

| Area | Capabilities / Tools | Execution & Controls |
| :--- | :--- | :--- |
| **Reconnaissance & Discovery** | Subfinder, OWASP Amass, HTTPX, Naabu, GAU, Katana | Validated inputs, live command preview, `shell=False` |
| **Hunt & Intelligence** | Candidate correlation, severity/risk filtering, batch approval | Human-in-the-loop approval & scope checks |
| **Validation & Evidence** | Controlled validation workflows & hashed artifacts | Isolated execution with audit logging |
| **Governance & Audit** | TOTP MFA, session controls, SHA-256 audit log | Operator & worker accountability trail |

---

## Interface Showcase

### Reconnaissance & Asset Discovery
Configure scope context, concurrency, runtime limits, and safety presets before running jobs.

![POLEAXE Reconnaissance](docs/screenshots/recon.png)

### Hunt Mode & Intelligence Workbench
Filter candidates by severity, risk class, and scope status, then approve or run batches under policy controls.

![POLEAXE Hunt and Intelligence](docs/screenshots/hunt.png)

### Execution Monitor & Live Stream
Monitor queued and completed jobs alongside live output and command previews.

![POLEAXE Execution Monitor](docs/screenshots/monitor.png)

### Settings, TOTP MFA & Audit Log
Review control plane settings, configure TOTP MFA, and verify the SHA-256 audit chain.

![POLEAXE Settings and Audit](docs/screenshots/settings.png)

---

## Quick Start

```bash
git clone [https://github.com/Fattah-990/POLEAXE.git](https://github.com/Fattah-990/POLEAXE.git)
cd POLEAXE
