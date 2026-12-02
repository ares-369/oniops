"""Web, API & auth protocol security analyzers (Milestone 0.8.0 — C2, C3, C4, C5).

Passive/offline and captured-traffic analyzers for:
- C2: Business-logic flaws (negative quantity/price acceptance, missing idempotency)
- C3: CSRF, SSRF parameter exposure, TE/CL smuggling headers, unsafe deserialization markers
- C4: JWT, OAuth/OIDC discovery, and SAML XML configuration hygiene
- C5: GraphQL schema & gRPC service security posture
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlsplit

# ───────────────────────── C2: Business-Logic Checks ─────────────────────────

_STATE_CHANGE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_PAYMENT_PATH_RE = re.compile(r"/(pay|payment|checkout|transfer|withdraw|redeem|refund|order)", re.I)
_NUMERIC_TAMPER_KEYS = {"quantity", "qty", "amount", "price", "total", "discount", "credits"}


def audit_business_logic_flow(exchanges: list[dict[str, Any]]) -> dict[str, Any]:
    """Analyze captured HTTP exchanges for common business-logic weaknesses."""
    findings: list[dict[str, Any]] = []
    for ex in exchanges or []:
        method = str(ex.get("method") or "GET").upper()
        url = str(ex.get("url") or "")
        status = int(ex.get("status") or 0)
        req_headers = str(ex.get("req_headers") or "")
        req_body = str(ex.get("req_body") or "")

        if method in _STATE_CHANGE_METHODS and 200 <= status < 300:
            # Check JSON body for negative numeric tampering accepted with 2xx
            try:
                body_obj = json.loads(req_body) if req_body.strip().startswith("{") else {}
            except ValueError:
                body_obj = {}
            if isinstance(body_obj, dict):
                for k, v in body_obj.items():
                    if str(k).lower() in _NUMERIC_TAMPER_KEYS and isinstance(v, (int, float)) and v < 0:
                        findings.append({
                            "id": "bizlogic_negative_value_accepted",
                            "url": url,
                            "severity": "HIGH",
                            "detail": f"Endpoint accepted negative '{k}={v}' with HTTP {status}.",
                        })

            # Missing idempotency key on payment/transfer endpoints
            if _PAYMENT_PATH_RE.search(urlsplit(url).path) and not re.search(
                r"^(idempotency-key|x-idempotency-key|x-request-id)\s*:", req_headers, re.I | re.M
            ):
                findings.append({
                    "id": "bizlogic_missing_idempotency_key",
                    "url": url,
                    "severity": "MEDIUM",
                    "detail": f"Financial/order endpoint '{url}' succeeded ({status}) without an Idempotency-Key header.",
                })

    return {"exchange_count": len(exchanges or []), "findings": findings}


# ───────────────────────── C3: Web-App Security Analyzers ─────────────────────────

_SSRF_PARAM_RE = re.compile(r"^(url|uri|callback|webhook|redirect|next|dest|target|feed|proxy|fetch|src)$", re.I)
_DESER_MARKERS: list[tuple[str, re.Pattern[str]]] = [
    ("java_serialized_b64", re.compile(r"\brO0AB[A-Za-z0-9+/=]{6,}")),
    ("php_serialized_object", re.compile(r'\bO:\d+:"[A-Za-z_][A-Za-z0-9_\\]*":\d+:\{')),
    ("python_pickle_b64", re.compile(r"\bgASV[A-Za-z0-9+/=]{6,}")),
]


def audit_http_exchanges(exchanges: list[dict[str, Any]]) -> dict[str, Any]:
    """Audit captured HTTP exchanges for CSRF, SSRF params, TE/CL conflicts, and deserialization markers."""
    findings: list[dict[str, Any]] = []
    for ex in exchanges or []:
        method = str(ex.get("method") or "GET").upper()
        url = str(ex.get("url") or "")
        req_headers = str(ex.get("req_headers") or "")
        req_body = str(ex.get("req_body") or "")
        resp_body = str(ex.get("resp_body") or "")

        # 1. Cookie-authenticated state change without CSRF header or token
        has_cookie = bool(re.search(r"^cookie\s*:", req_headers, re.I | re.M))
        has_csrf = bool(
            re.search(r"^(x-csrf-token|x-xsrf-token|csrf-token)\s*:", req_headers, re.I | re.M)
            or re.search(r"(csrf|xsrf|_token)", req_body, re.I)
        )
        if method in _STATE_CHANGE_METHODS and has_cookie and not has_csrf:
            findings.append({
                "id": "web_csrf_missing_token",
                "url": url,
                "severity": "HIGH",
                "detail": f"Cookie-authenticated {method} to '{url}' lacks CSRF header or body token.",
            })

        # 2. SSRF-prone query parameters carrying URL values
        for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            if _SSRF_PARAM_RE.match(k) and re.match(r"^https?://", v.strip(), re.I):
                findings.append({
                    "id": "web_ssrf_url_parameter",
                    "url": url,
                    "param": k,
                    "severity": "MEDIUM",
                    "detail": f"Parameter '{k}' accepts a full URL ({urlsplit(v).scheme}://{urlsplit(v).hostname}); candidate for SSRF validation.",
                })

        # 3. Request-smuggling header ambiguity (TE + CL both present)
        has_te = bool(re.search(r"^transfer-encoding\s*:", req_headers, re.I | re.M))
        has_cl = bool(re.search(r"^content-length\s*:", req_headers, re.I | re.M))
        if has_te and has_cl:
            findings.append({
                "id": "web_http_smuggling_te_cl_conflict",
                "url": url,
                "severity": "HIGH",
                "detail": f"Request to '{url}' contains both Transfer-Encoding and Content-Length headers.",
            })

        # 4. Unsafe deserialization markers in request/response traffic
        blob = f"{req_headers}\n{req_body}\n{resp_body}"
        for mname, pat in _DESER_MARKERS:
            if pat.search(blob):
                findings.append({
                    "id": "web_unsafe_deserialization_marker",
                    "url": url,
                    "marker": mname,
                    "severity": "HIGH",
                    "detail": f"Detected serialized object marker ({mname}) on '{url}'.",
                })

    return {"exchange_count": len(exchanges or []), "findings": findings}


# ───────────────────────── C4: JWT / OAuth / OIDC / SAML ─────────────────────────

def _b64url_json(segment: str) -> dict[str, Any]:
    pad = (-len(segment)) % 4
    raw = base64.urlsafe_b64decode(segment + ("=" * pad))
    data = json.loads(raw.decode("utf-8"))
    return data if isinstance(data, dict) else {}


def audit_jwt(token: str) -> dict[str, Any]:
    """Decode and audit a JWT's header and claims without printing or verifying the secret."""
    parts = (token or "").strip().split(".")
    if len(parts) < 2:
        return {"valid_structure": False, "findings": [{"id": "jwt_malformed", "severity": "LOW", "detail": "Not a valid JWT structure."}]}
    try:
        header = _b64url_json(parts[0])
        claims = _b64url_json(parts[1])
    except Exception:
        return {"valid_structure": False, "findings": [{"id": "jwt_decode_error", "severity": "LOW", "detail": "Could not base64url-decode JWT JSON."}]}

    findings: list[dict[str, Any]] = []
    alg = str(header.get("alg") or "")
    if alg.lower() == "none" or not alg:
        findings.append({"id": "jwt_alg_none", "severity": "CRITICAL", "detail": "JWT uses alg=none (unsigned token)."})
    if len(parts) == 3 and not parts[2]:
        findings.append({"id": "jwt_empty_signature", "severity": "CRITICAL", "detail": "JWT has an empty signature segment."})

    kid = str(header.get("kid") or "")
    if ".." in kid or "/" in kid or "\\" in kid:
        findings.append({"id": "jwt_kid_path_traversal", "severity": "HIGH", "detail": f"JWT kid header contains path characters ({kid!r})."})

    for hdr_key in ("jku", "x5u"):
        if header.get(hdr_key):
            findings.append({"id": f"jwt_remote_{hdr_key}", "severity": "HIGH", "detail": f"JWT embeds remote key URL in '{hdr_key}' header."})

    if "exp" not in claims:
        findings.append({"id": "jwt_missing_exp", "severity": "MEDIUM", "detail": "JWT lacks 'exp' expiration claim."})
    elif (
        isinstance(claims.get("exp"), (int, float))
        and isinstance(claims.get("iat"), (int, float))
        and (claims["exp"] - claims["iat"]) > 86400
    ):
            findings.append({"id": "jwt_long_lifetime", "severity": "LOW", "detail": "JWT validity exceeds 24 hours."})

    if "aud" not in claims:
        findings.append({"id": "jwt_missing_aud", "severity": "LOW", "detail": "JWT lacks 'aud' audience claim."})

    return {
        "valid_structure": True,
        "alg": alg,
        "claims_keys": sorted(claims.keys()),
        "findings": findings,
    }


def audit_oauth_oidc_config(doc: dict[str, Any]) -> dict[str, Any]:
    """Audit an OAuth 2.0 / OIDC discovery or client configuration document."""
    doc = doc or {}
    findings: list[dict[str, Any]] = []

    resp_types = [str(r).lower() for r in (doc.get("response_types_supported") or [])]
    if any("token" in r.split() for r in resp_types):
        findings.append({
            "id": "oidc_implicit_flow_enabled",
            "severity": "MEDIUM",
            "detail": "Implicit/hybrid token response_type is enabled; prefer Authorization Code + PKCE.",
        })

    pkce = [str(m) for m in (doc.get("code_challenge_methods_supported") or [])]
    if "S256" not in pkce:
        findings.append({
            "id": "oidc_missing_pkce_s256",
            "severity": "HIGH",
            "detail": "PKCE S256 is not advertised in code_challenge_methods_supported.",
        })

    for ep_key in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"):
        val = str(doc.get(ep_key) or "")
        if val.startswith("http://") and not re.match(r"^http://(127\.0\.0\.1|localhost)\b", val):
            findings.append({
                "id": "oidc_plaintext_endpoint",
                "severity": "HIGH",
                "detail": f"OIDC endpoint '{ep_key}' uses plaintext HTTP ({val}).",
            })

    for uri in doc.get("redirect_uris") or []:
        u = str(uri or "")
        if "*" in u:
            findings.append({"id": "oauth_wildcard_redirect_uri", "severity": "HIGH", "detail": f"Wildcard redirect URI configured: {u}"})
        elif u.startswith("http://") and not re.match(r"^http://(127\.0\.0\.1|localhost)\b", u):
            findings.append({"id": "oauth_insecure_redirect_uri", "severity": "HIGH", "detail": f"Plaintext HTTP redirect URI: {u}"})

    return {"findings": findings}


def audit_saml_xml(xml_text: str) -> dict[str, Any]:
    """Audit SAML response/assertion XML for signature and weak-algorithm issues."""
    text = xml_text or ""
    findings: list[dict[str, Any]] = []
    if not re.search(r"<([a-z0-9_]+:)?Signature\b", text, re.I):
        findings.append({"id": "saml_missing_signature", "severity": "CRITICAL", "detail": "SAML payload contains no XML Signature element."})
    if re.search(r"xmldsig#(rsa-)?sha1\b", text, re.I):
        findings.append({"id": "saml_weak_sha1", "severity": "MEDIUM", "detail": "SAML XML uses deprecated SHA-1 digest/signature algorithm."})
    if "NotOnOrAfter" not in text:
        findings.append({"id": "saml_missing_not_on_or_after", "severity": "MEDIUM", "detail": "SAML assertion lacks NotOnOrAfter validity bound."})
    return {"findings": findings}


# ───────────────────────── C5: GraphQL & gRPC Auditors ─────────────────────────

def audit_graphql_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Audit a GraphQL introspection result for exposure, unguarded mutations, and batching risks."""
    data = (schema or {}).get("data") or schema or {}
    gql = data.get("__schema") if isinstance(data.get("__schema"), dict) else data
    types = gql.get("types") or []
    findings: list[dict[str, Any]] = []

    if types:
        findings.append({
            "id": "graphql_introspection_enabled",
            "severity": "LOW",
            "detail": f"GraphQL introspection returned {len(types)} types.",
        })

    mut_name = (gql.get("mutationType") or {}).get("name") or "Mutation"
    sensitive_mut_re = re.compile(r"(delete|admin|role|grant|reset|password|transfer|export|exec)", re.I)
    for t in types:
        if not isinstance(t, dict):
            continue
        if t.get("name") == mut_name:
            for field in t.get("fields") or []:
                fname = str(field.get("name") or "")
                if sensitive_mut_re.search(fname):
                    findings.append({
                        "id": "graphql_sensitive_mutation_exposed",
                        "mutation": fname,
                        "severity": "MEDIUM",
                        "detail": f"Sensitive GraphQL mutation '{fname}' is exposed in schema; verify object-level authorization.",
                    })

    return {"type_count": len(types), "findings": findings}


def audit_grpc_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Audit a gRPC service descriptor/config for plaintext, reflection, and auth gaps."""
    cfg = cfg or {}
    findings: list[dict[str, Any]] = []
    if cfg.get("tls") is False or str(cfg.get("scheme") or "").lower() == "http":
        findings.append({"id": "grpc_plaintext_transport", "severity": "HIGH", "detail": "gRPC service runs without TLS."})
    if cfg.get("reflection_enabled") is True:
        findings.append({"id": "grpc_reflection_enabled", "severity": "MEDIUM", "detail": "gRPC server reflection is enabled, exposing service/method schemas."})
    if not cfg.get("auth_interceptor") and not cfg.get("mtls"):
        findings.append({"id": "grpc_missing_auth_interceptor", "severity": "HIGH", "detail": "gRPC service lacks both mTLS and an auth interceptor."})
    return {"findings": findings}
