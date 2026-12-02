"""HAR / browser session import and authenticated workflow helpers (Milestone 0.8.0 — C1).

Imports standard HAR 1.2 archives into OniOps' scope-gated TrafficStore (with
automatic secret redaction and SHA-256 integrity hashing), audits Playwright
storage_state session exports for cookie security flags, and provides a
pure-stdlib RFC 6238 TOTP generator for authorized MFA test accounts.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .scope import Scope, ScopeViolation
from .traffic import TrafficStore


def _headers_to_text(headers: list[dict[str, Any]] | None) -> str:
    lines: list[str] = []
    for h in headers or []:
        if not isinstance(h, dict):
            continue
        name = str(h.get("name") or "").strip()
        val = str(h.get("value") or "")
        if name:
            lines.append(f"{name}: {val}")
    return "\n".join(lines)


def import_har_to_traffic_store(
    har: dict[str, Any] | str | Path,
    store: TrafficStore,
    *,
    scope: Scope,
    assessment: str = "",
    max_entries: int = 500,
) -> dict[str, Any]:
    """Ingest in-scope HTTP exchanges from a HAR 1.2 dict or file into TrafficStore.

    Out-of-scope entries are skipped (never stored). All stored entries pass through
    TrafficStore's secret redaction and SHA-256 hashing.
    """
    if isinstance(har, (str, Path)):
        har_data = json.loads(Path(har).expanduser().read_text(encoding="utf-8"))
    else:
        har_data = har

    entries = ((har_data or {}).get("log") or {}).get("entries") or []
    imported_ids: list[int] = []
    skipped_out_of_scope = 0
    skipped_invalid = 0

    for entry in entries[:max_entries]:
        if not isinstance(entry, dict):
            skipped_invalid += 1
            continue
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = str(req.get("url") or "").strip()
        method = str(req.get("method") or "GET").upper()
        if not url:
            skipped_invalid += 1
            continue

        req_headers = _headers_to_text(req.get("headers"))
        post_data = req.get("postData") or {}
        req_body = str(post_data.get("text") or "") if isinstance(post_data, dict) else ""

        status = int(resp.get("status") or 0)
        resp_headers = _headers_to_text(resp.get("headers"))
        content = resp.get("content") or {}
        resp_body = str(content.get("text") or "") if isinstance(content, dict) else ""

        try:
            rec = store.record_exchange(
                url=url,
                method=method,
                req_headers=req_headers,
                req_body=req_body,
                status=status,
                resp_headers=resp_headers,
                resp_body=resp_body,
                assessment=assessment,
                scope=scope,
            )
            imported_ids.append(int(rec["evidence_id"]))
        except ScopeViolation:
            skipped_out_of_scope += 1
        except (ValueError, KeyError):
            skipped_invalid += 1

    return {
        "total_entries": min(len(entries), max_entries),
        "imported": len(imported_ids),
        "imported_ids": imported_ids,
        "skipped_out_of_scope": skipped_out_of_scope,
        "skipped_invalid": skipped_invalid,
    }


def audit_storage_state(
    storage_state: dict[str, Any] | str | Path,
    *,
    target_origin: str = "",
) -> dict[str, Any]:
    """Audit a Playwright storage_state.json export for cookie & token hygiene.

    Never returns raw cookie or localStorage values.
    """
    if isinstance(storage_state, (str, Path)):
        data = json.loads(Path(storage_state).expanduser().read_text(encoding="utf-8"))
    else:
        data = storage_state or {}

    target_host = (urlsplit(target_origin).hostname or "").lower() if target_origin else ""
    cookies = data.get("cookies") or []
    origins = data.get("origins") or []

    findings: list[dict[str, Any]] = []
    audited_cookies = 0

    for c in cookies:
        if not isinstance(c, dict):
            continue
        domain = str(c.get("domain") or "").lstrip(".").lower()
        if target_host and domain and not (target_host == domain or target_host.endswith("." + domain)):
            continue
        audited_cookies += 1
        cname = str(c.get("name") or "<unnamed>")
        is_session_like = any(k in cname.lower() for k in ("sess", "auth", "token", "jwt", "sid", "csrf"))
        if is_session_like and not c.get("httpOnly"):
            findings.append({
                "id": "cookie_missing_httponly",
                "cookie": cname,
                "domain": domain,
                "severity": "HIGH",
                "detail": f"Session-like cookie '{cname}' on '{domain}' lacks HttpOnly flag.",
            })
        if is_session_like and not c.get("secure"):
            findings.append({
                "id": "cookie_missing_secure",
                "cookie": cname,
                "domain": domain,
                "severity": "HIGH",
                "detail": f"Session-like cookie '{cname}' on '{domain}' lacks Secure flag.",
            })
        same_site = str(c.get("sameSite") or "None").lower()
        if is_session_like and same_site == "none":
            findings.append({
                "id": "cookie_samesite_none",
                "cookie": cname,
                "domain": domain,
                "severity": "MEDIUM",
                "detail": f"Session-like cookie '{cname}' on '{domain}' uses SameSite=None.",
            })

    local_storage_secret_keys: list[str] = []
    for orig in origins:
        if not isinstance(orig, dict):
            continue
        for item in orig.get("localStorage") or []:
            if not isinstance(item, dict):
                continue
            k = str(item.get("name") or "")
            if any(tok in k.lower() for tok in ("token", "jwt", "auth", "secret", "session", "api_key")):
                local_storage_secret_keys.append(k)
                findings.append({
                    "id": "token_in_local_storage",
                    "key": k,
                    "origin": str(orig.get("origin") or ""),
                    "severity": "MEDIUM",
                    "detail": f"Auth/token key '{k}' stored in browser localStorage (accessible to XSS).",
                })

    return {
        "audited_cookies": audited_cookies,
        "local_storage_token_keys": local_storage_secret_keys,
        "findings": findings,
    }


def generate_totp(secret_b32: str, *, timestamp: int | None = None, step: int = 30, digits: int = 6) -> str:
    """RFC 6238 TOTP generator (pure stdlib) for authorized MFA test accounts."""
    cleaned = secret_b32.strip().replace(" ", "").upper()
    pad = (-len(cleaned)) % 8
    key = base64.b32decode(cleaned + ("=" * pad), casefold=True)
    counter = int((time.time() if timestamp is None else timestamp) // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code).zfill(digits)
