# Security Policy & Responsible Use

## Authorized Use Only
POLEAXE is built for authorized security assessments, bug bounty programs with explicit Rules of Engagement (RoE), and isolated laboratory environments. Operators are solely responsible for ensuring written authorization and compliance with applicable laws before scanning or testing any target.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.7.x` | Supported (active security & bug fixes) |
| `1.0.6.x` | Upgrade to `1.0.7` recommended |
| `< 1.0.6` | Unsupported |

## Reporting a Vulnerability in POLEAXE
If you discover a security vulnerability in POLEAXE itself, please report it privately rather than opening a public GitHub issue with exploit details:

- **Private Security Advisory (Preferred):** https://github.com/Fattah-990/POLEAXE/security/advisories/new
- **Response Target:** Initial acknowledgement within **72 hours**, followed by triage and coordinated disclosure once a fix is verified.

### In-Scope Vulnerability Classes
- Fail-closed **ScopeEngine** or **Egress Gateway** bypasses (DNS rebinding, SSRF, newline/header smuggling)
- Command injection or arbitrary file read/write in Tool Adapters or Repository Center
- Authentication, TOTP MFA, CSRF, session revocation, or workspace IDOR flaws
- **AuthVault** credential exposure or SHA-256 Audit Chain integrity bypasses
