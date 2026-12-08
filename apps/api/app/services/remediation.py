"""
POLEAXE v1.0.7 R6 — Context-Aware Remediation Engine
Generates concrete, framework-aware remediation guidance from CWE, verdict, and detected target stack.
"""
from __future__ import annotations

from typing import Iterable, List, Optional


def generate_context_aware_remediation(
    *,
    cwe: Optional[str] = None,
    title: str = "",
    verdict: str = "",
    technologies: Optional[Iterable[str]] = None,
    endpoint: str = "",
) -> str:
    cwe_up = (cwe or "").strip().upper()
    low_title = (title or "").lower()
    low_verdict = (verdict or "").lower()
    techs = [str(t).strip().lower() for t in (technologies or []) if str(t).strip()]
    tech_blob = " ".join(techs)

    blocks: List[str] = []

    # 1. Core vulnerability-class fix
    if (
        cwe_up in ("CWE-639", "CWE-284", "CWE-863")
        or low_verdict in ("likely_idor_bola", "partial_metadata_leak", "object_existence_oracle")
        or any(k in low_title for k in ("idor", "bola", "access control", "metadata leak", "existence oracle"))
    ):
        blocks.append(
            "Enforce server-side object-level authorization (BOLA/IDOR protection) on every request: "
            "derive the caller's tenant/user identity strictly from the verified session/JWT and scope database queries "
            "with an explicit ownership predicate (e.g., WHERE id = :id AND owner_id = :caller_id)."
        )
        if low_verdict == "object_existence_oracle" or "existence oracle" in low_title:
            blocks.append(
                "Return an identical status code and normalized response body (e.g., uniform 404 Not Found) "
                "for both unauthorized and non-existent object IDs to eliminate object-existence oracles."
            )
    elif cwe_up in ("CWE-287", "CWE-306") or low_verdict == "broken_auth_unauthenticated":
        blocks.append(
            "Require authenticated session verification before executing this handler (fail-closed default-deny middleware). "
            "Reject missing, malformed, or expired credentials with HTTP 401 before touching business logic."
        )
    elif cwe_up == "CWE-601" or "redirect" in low_title:
        blocks.append(
            "Validate redirect destinations against a strict server-side allowlist of exact paths or trusted origins. "
            "Reject protocol-relative URLs (//evil.com), backslash tricks, and arbitrary external hosts."
        )
    elif cwe_up == "CWE-79" or "xss" in low_title:
        blocks.append(
            "Apply context-aware output encoding (HTML entity, attribute, JS, or URL encoding), eliminate unsafe DOM sinks "
            "(innerHTML / dangerouslySetInnerHTML), and enforce a strict Content-Security-Policy without 'unsafe-inline'."
        )
    elif cwe_up == "CWE-89" or "sql" in low_title:
        blocks.append(
            "Replace all dynamic SQL string concatenation with parameterized queries / prepared statements, "
            "and allowlist any dynamic ORDER BY / column identifiers."
        )
    elif "dangling cname" in low_title or "takeover" in low_title:
        blocks.append(
            "Remove the stale DNS CNAME record pointing to the unclaimed third-party cloud/SaaS resource, "
            "or immediately reclaim and bind the target service resource under organization control."
        )
    elif "cors" in low_title or cwe_up == "CWE-942":
        blocks.append(
            "Do not reflect arbitrary Origin headers with Access-Control-Allow-Credentials: true. "
            "Check Origin against an exact server-side allowlist and include 'Vary: Origin'."
        )
    elif any(k in low_title for k in ("swagger", "openapi", "graphql", "actuator", "metrics", "debug")):
        blocks.append(
            "Disable or restrict diagnostic/schema endpoints (Swagger, GraphQL introspection, Actuator, /metrics, /debug) "
            "in production behind internal network ACLs or strong admin authentication."
        )
    else:
        blocks.append(
            "Apply least-privilege access controls, strict server-side input validation, and vendor security patches "
            "on the affected endpoint before re-verifying."
        )

    # 2. Stack-specific implementation guidance (only when stack is actually detected)
    stack_notes: List[str] = []
    if any(k in tech_blob for k in ("spring", "springboot", "tomcat")):
        stack_notes.append(
            "Spring Boot: enforce @PreAuthorize with ownership checks on controller/service methods, "
            "disable public /actuator/* exposure via management.endpoints.web.exposure.include=health."
        )
    if any(k in tech_blob for k in ("nextjs", "next.js")):
        stack_notes.append(
            "Next.js: perform session + ownership verification inside Route Handlers / Server Actions (do not rely solely on middleware) "
            "and avoid leaking internal fields in RSC/SSR props."
        )
    if any(k in tech_blob for k in ("express", "nodejs", "node.js")):
        stack_notes.append(
            "Node.js/Express: attach an explicit authorization guard middleware per route, use ORM scoped queries, "
            "and strip unpermitted response fields via an explicit DTO serializer."
        )
    if "django" in tech_blob:
        stack_notes.append(
            "Django/DRF: override get_queryset() to filter by request.user/tenant and enforce object permissions "
            "via BasePermission.has_object_permission()."
        )
    if "laravel" in tech_blob or "php" in tech_blob:
        stack_notes.append(
            "Laravel/PHP: enforce Policy checks ($this->authorize('view', $model)) and use Eloquent scopes "
            "bound to Auth::id() rather than raw request IDs."
        )
    if "nginx" in tech_blob:
        stack_notes.append(
            "Nginx: restrict internal/admin locations via allow/deny rules and ensure proxy_pass / alias directives "
            "do not allow path traversal or unauthenticated pass-through."
        )
    if "graphql" in tech_blob or "/graphql" in (endpoint or "").lower():
        stack_notes.append(
            "GraphQL: enforce field- and object-level authorization inside every resolver (not only at gateway level) "
            "and disable introspection in production."
        )
    if "s3" in tech_blob or "aws" in tech_blob:
        stack_notes.append(
            "AWS/S3: enable S3 Block Public Access, verify bucket ownership before pointing DNS records, "
            "and enforce least-privilege IAM/bucket policies."
        )

    if stack_notes:
        blocks.append("Stack-Specific Guidance (" + ", ".join(sorted(set(techs))[:5]) + "):\n- " + "\n- ".join(stack_notes))

    return "\n\n".join(blocks)
