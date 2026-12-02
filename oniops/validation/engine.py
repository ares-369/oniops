"""Deterministic finding validation engine.

Provides structured ValidationTemplate definitions with explicit preconditions,
scope enforcement, safe non-destructive constraints, guaranteed cleanup, and
independent deterministic verification.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from ..scope import Scope, ScopeViolation


@dataclass
class ValidationContext:
    """Runtime inputs supplied to a validation template."""

    target_url: str
    scope: Scope | None = None
    params: dict[str, Any] = field(default_factory=dict)
    http_get: Callable[..., dict[str, Any]] | None = None
    dry_run: bool = False


@dataclass
class ValidationResult:
    """Structured, tamper-evident outcome of a validation run."""

    template_id: str
    target_url: str
    status: str  # VERIFIED | NOT_REPRODUCED | PRECONDITION_FAILED | SCOPE_BLOCKED | ERROR
    verified: bool
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)
    evidence_sha256: str = ""
    cleanup_ran: bool = False
    cleanup_ok: bool = True
    timestamp: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "template_id": self.template_id,
            "target_url": self.target_url,
            "status": self.status,
            "verified": self.verified,
            "summary": self.summary,
            "evidence": self.evidence,
            "evidence_sha256": self.evidence_sha256,
            "cleanup_ran": self.cleanup_ran,
            "cleanup_ok": self.cleanup_ok,
            "timestamp": self.timestamp,
        }


@dataclass
class ValidationTemplate:
    """Declarative validation workflow with preconditions, safe constraints, and cleanup."""

    id: str
    name: str
    category: str
    description: str
    preconditions: list[Callable[[ValidationContext], tuple[bool, str]]]
    execute_fn: Callable[[ValidationContext], dict[str, Any]]
    verify_fn: Callable[[ValidationContext, dict[str, Any]], tuple[bool, str]]
    cleanup_fn: Callable[[ValidationContext, dict[str, Any]], None] | None = None
    safe_constraints: dict[str, Any] = field(
        default_factory=lambda: {"read_only": True, "max_requests": 4, "allow_destructive": False}
    )


def _evidence_hash(payload: dict[str, Any]) -> str:
    canon = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8", "replace")).hexdigest()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ValidationEngine:
    """Executes registered ValidationTemplates with scope, safety, and cleanup guarantees."""

    def __init__(self, templates: list[ValidationTemplate] | None = None) -> None:
        self._templates: dict[str, ValidationTemplate] = {}
        for tpl in templates or []:
            self.register(tpl)

    def register(self, template: ValidationTemplate) -> None:
        self._templates[template.id] = template

    def list_templates(self) -> list[dict[str, Any]]:
        return [
            {
                "id": t.id,
                "name": t.name,
                "category": t.category,
                "description": t.description,
                "safe_constraints": dict(t.safe_constraints),
            }
            for t in self._templates.values()
        ]

    def run(self, template_id: str, ctx: ValidationContext) -> ValidationResult:
        tpl = self._templates.get(template_id)
        if tpl is None:
            return ValidationResult(
                template_id=template_id,
                target_url=ctx.target_url,
                status="ERROR",
                verified=False,
                summary=f"Unknown validation template: {template_id}",
                timestamp=_now_iso(),
            )

        # 1. Scope gate
        if ctx.scope is not None:
            host = (urlsplit(ctx.target_url).hostname or "").strip()
            if not host:
                return ValidationResult(
                    template_id=tpl.id,
                    target_url=ctx.target_url,
                    status="SCOPE_BLOCKED",
                    verified=False,
                    summary="Malformed target URL (missing hostname).",
                    timestamp=_now_iso(),
                )
            try:
                ctx.scope.resolve(host)
            except ScopeViolation as exc:
                return ValidationResult(
                    template_id=tpl.id,
                    target_url=ctx.target_url,
                    status="SCOPE_BLOCKED",
                    verified=False,
                    summary=f"Out of scope: {exc}",
                    timestamp=_now_iso(),
                )

        # 2. Safe constraints gate
        if tpl.safe_constraints.get("allow_destructive") is True:
            return ValidationResult(
                template_id=tpl.id,
                target_url=ctx.target_url,
                status="ERROR",
                verified=False,
                summary="Destructive validation templates are disallowed by safety policy.",
                timestamp=_now_iso(),
            )

        # 3. Preconditions
        for check in tpl.preconditions:
            ok, reason = check(ctx)
            if not ok:
                return ValidationResult(
                    template_id=tpl.id,
                    target_url=ctx.target_url,
                    status="PRECONDITION_FAILED",
                    verified=False,
                    summary=reason,
                    timestamp=_now_iso(),
                )

        if ctx.dry_run:
            return ValidationResult(
                template_id=tpl.id,
                target_url=ctx.target_url,
                status="NOT_REPRODUCED",
                verified=False,
                summary="Dry-run mode: scope and preconditions passed; execution skipped.",
                timestamp=_now_iso(),
            )

        # 4. Execute + guaranteed cleanup
        raw_evidence: dict[str, Any] = {}
        cleanup_ran = False
        cleanup_ok = True
        try:
            raw_evidence = tpl.execute_fn(ctx) or {}
        except Exception as exc:
            return ValidationResult(
                template_id=tpl.id,
                target_url=ctx.target_url,
                status="ERROR",
                verified=False,
                summary=f"Execution error: {exc}",
                timestamp=_now_iso(),
            )
        finally:
            if tpl.cleanup_fn is not None:
                cleanup_ran = True
                try:
                    tpl.cleanup_fn(ctx, raw_evidence)
                except Exception:
                    cleanup_ok = False

        # 5. Independent deterministic verification
        try:
            is_verified, summary = tpl.verify_fn(ctx, raw_evidence)
        except Exception as exc:
            return ValidationResult(
                template_id=tpl.id,
                target_url=ctx.target_url,
                status="ERROR",
                verified=False,
                summary=f"Verification error: {exc}",
                evidence=raw_evidence,
                evidence_sha256=_evidence_hash(raw_evidence),
                cleanup_ran=cleanup_ran,
                cleanup_ok=cleanup_ok,
                timestamp=_now_iso(),
            )

        return ValidationResult(
            template_id=tpl.id,
            target_url=ctx.target_url,
            status="VERIFIED" if is_verified else "NOT_REPRODUCED",
            verified=bool(is_verified),
            summary=summary,
            evidence=raw_evidence,
            evidence_sha256=_evidence_hash(raw_evidence),
            cleanup_ran=cleanup_ran,
            cleanup_ok=cleanup_ok,
            timestamp=_now_iso(),
        )


def scoped_http_get(scope: Scope, *, timeout: int = 10, verify_tls: bool = True,
                    max_body: int = 200_000) -> Callable[..., dict[str, Any]]:
    """Return a read-only GET function that checks every URL against ``scope``.

    Redirects are not followed (a redirect could leave scope), and the response
    body is truncated to ``max_body`` characters.
    """
    import requests

    def _get(url: str, headers: dict[str, str] | None = None) -> dict[str, Any]:
        host = (urlsplit(url).hostname or "").strip()
        if not host:
            raise ScopeViolation("Malformed URL (missing hostname).")
        scope.resolve(host)
        resp = requests.get(url, headers=headers or {}, timeout=timeout,
                            allow_redirects=False, verify=verify_tls)
        return {"status": resp.status_code, "headers": dict(resp.headers),
                "body": resp.text[:max_body]}

    return _get


# ───────────────────────── Built-in Safe Validation Templates ─────────────────────────

def _require_http_get(ctx: ValidationContext) -> tuple[bool, str]:
    if ctx.http_get is None:
        return False, "No HTTP getter provided in ValidationContext."
    return True, ""


def _require_param(key: str) -> Callable[[ValidationContext], tuple[bool, str]]:
    def _chk(ctx: ValidationContext) -> tuple[bool, str]:
        if not ctx.params.get(key):
            return False, f"Missing required parameter '{key}'."
        return True, ""
    return _chk


def _exec_cross_principal_read(ctx: ValidationContext) -> dict[str, Any]:
    if ctx.http_get is None:
        raise RuntimeError("http_get required")
    owner_resp = ctx.http_get(ctx.target_url, headers={"Authorization": str(ctx.params["owner_auth"])})
    peer_resp = ctx.http_get(ctx.target_url, headers={"Authorization": str(ctx.params["peer_auth"])})
    return {
        "owner_status": int(owner_resp.get("status") or 0),
        "peer_status": int(peer_resp.get("status") or 0),
        "owner_len": len(str(owner_resp.get("body") or "")),
        "peer_len": len(str(peer_resp.get("body") or "")),
        "owner_hash": hashlib.sha256(str(owner_resp.get("body") or "").encode()).hexdigest(),
        "peer_hash": hashlib.sha256(str(peer_resp.get("body") or "").encode()).hexdigest(),
    }


def _verify_cross_principal_read(_ctx: ValidationContext, ev: dict[str, Any]) -> tuple[bool, str]:
    if ev.get("owner_status") == 200 and ev.get("peer_status") == 200 and ev.get("owner_hash") == ev.get("peer_hash") and ev.get("owner_len", 0) > 0:
        return True, "Peer principal read identical 200 response body as owner (read-only authorization boundary violation)."
    return False, f"Access properly differentiated (owner={ev.get('owner_status')}, peer={ev.get('peer_status')})."


def _exec_cors_policy(ctx: ValidationContext) -> dict[str, Any]:
    if ctx.http_get is None:
        raise RuntimeError("http_get required")
    test_origin = str(ctx.params.get("origin") or "https://untrusted.example.invalid")
    resp = ctx.http_get(ctx.target_url, headers={"Origin": test_origin})
    hdrs = {str(k).lower(): str(v) for k, v in (resp.get("headers") or {}).items()}
    return {
        "tested_origin": test_origin,
        "status": int(resp.get("status") or 0),
        "acao": hdrs.get("access-control-allow-origin", ""),
        "acac": hdrs.get("access-control-allow-credentials", ""),
    }


def _verify_cors_policy(_ctx: ValidationContext, ev: dict[str, Any]) -> tuple[bool, str]:
    if ev.get("acao") == ev.get("tested_origin") and ev.get("acac", "").lower() == "true":
        return True, "Server reflects arbitrary Origin with Access-Control-Allow-Credentials: true."
    return False, "CORS policy did not reflect untrusted Origin with credentials."


def _exec_callback_observability(ctx: ValidationContext) -> dict[str, Any]:
    token = str(ctx.params["canary_token"])
    observed = [str(x) for x in (ctx.params.get("observed_callbacks") or [])]
    return {"canary_token": token, "matched": any(token in item for item in observed)}


def _verify_callback_observability(_ctx: ValidationContext, ev: dict[str, Any]) -> tuple[bool, str]:
    if ev.get("matched"):
        return True, "Authorized out-of-band canary token observed on user-owned callback receiver."
    return False, "Canary token was not observed on callback receiver."


def default_engine() -> ValidationEngine:
    """Return a ValidationEngine preloaded with safe, non-destructive verification templates."""
    return ValidationEngine([
        ValidationTemplate(
            id="cross_principal_read",
            name="Cross-Principal Read Authorization Check",
            category="authorization",
            description="Read-only comparison of owner vs peer principal responses on the same resource URL.",
            preconditions=[_require_http_get, _require_param("owner_auth"), _require_param("peer_auth")],
            execute_fn=_exec_cross_principal_read,
            verify_fn=_verify_cross_principal_read,
        ),
        ValidationTemplate(
            id="cors_credential_reflection",
            name="CORS Arbitrary Origin + Credentials Check",
            category="web_headers",
            description="Verifies whether an endpoint reflects an untrusted Origin header alongside Allow-Credentials: true.",
            preconditions=[_require_http_get],
            execute_fn=_exec_cors_policy,
            verify_fn=_verify_cors_policy,
        ),
        ValidationTemplate(
            id="callback_observability",
            name="Out-of-Band Canary Callback Verification",
            category="ssrf_validation",
            description="Deterministically verifies whether a controlled canary token reached an authorized callback receiver.",
            preconditions=[_require_param("canary_token")],
            execute_fn=_exec_callback_observability,
            verify_fn=_verify_callback_observability,
        ),
    ])
