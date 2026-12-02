"""7-Question Triage Gate, VRT (P1-P5) Mapping & Attack-Surface Ranker (1.2.1-beta)."""

from __future__ import annotations

import re
from typing import Any

_RAW_SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{14,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{24,})"
)

_VRT_TABLE: dict[str, tuple[str, str, str]] = {
    "rce": ("P1", "Server-Side Injection > Remote Code Execution", "CWE-94"),
    "sqli": ("P1", "Server-Side Injection > SQL Injection", "CWE-89"),
    "ssrf": ("P1", "Server-Side Request Forgery (Internal)", "CWE-918"),
    "bola": ("P1", "Broken Access Control > IDOR / BOLA", "CWE-639"),
    "mcp_poisoning": ("P1", "AI/Agentic > MCP Tool-Description Poisoning", "CWE-74"),
    "rag_isolation": ("P2", "AI/Agentic > Cross-Tenant RAG Data Leakage", "CWE-200"),
    "ad_identity": ("P2", "Identity & IAM > Privilege Escalation Path", "CWE-269"),
    "jwt": ("P2", "Broken Authentication > JWT Validation Flaw", "CWE-347"),
    "web_headers": ("P2", "Cross-Origin Resource Sharing Misconfiguration", "CWE-942"),
    "csrf": ("P3", "Cross-Site Request Forgery", "CWE-352"),
    "bizlogic": ("P3", "Business Logic Vulnerability", "CWE-840"),
    "api_exposure": ("P3", "Sensitive Data Exposure > API Spec / Admin Route", "CWE-200"),
    "graphql": ("P3", "API Security > GraphQL Introspection / Mutation Exposure", "CWE-200"),
    "tls_crypto": ("P4", "Cryptographic Weakness / Legacy Cipher", "CWE-327"),
    "service_exposure": ("P4", "Network Exposure > Unnecessary Service", "CWE-284"),
}


def map_to_vrt(category: str, severity: str = "MEDIUM") -> dict[str, str]:
    """Map an OniOps finding category + severity to Bugcrowd VRT priority (P1-P5) and CWE."""
    cat = (category or "").strip().lower()
    if cat in _VRT_TABLE:
        prio, label, cwe = _VRT_TABLE[cat]
        return {"priority": prio, "vrt_category": label, "cwe": cwe}
    sev = (severity or "MEDIUM").upper()
    fallback = {"CRITICAL": "P1", "HIGH": "P2", "MEDIUM": "P3", "LOW": "P4", "INFO": "P5"}.get(sev, "P4")
    return {"priority": fallback, "vrt_category": f"General > {cat or 'Unclassified'}", "cwe": "CWE-693"}


def run_triage_gate(
    finding: dict[str, Any],
    *,
    existing_keys: set[tuple[str, str, str]] | None = None,
) -> dict[str, Any]:
    """Run the deterministic 7-Question Triage Gate on a finding before reporting."""
    target = str(finding.get("target_ip") or finding.get("target") or finding.get("url") or "").strip()
    title = str(finding.get("title") or "").strip()
    category = str(finding.get("category") or "").strip()
    severity = str(finding.get("severity") or "INFO").upper()
    status = str(finding.get("status") or "OBSERVED").upper()
    evidence = str(finding.get("evidence") or "")
    repro = finding.get("repro_cmd") or finding.get("repro_display") or finding.get("capture_id")
    ev_hash = str(finding.get("evidence_sha256") or finding.get("sha256") or "")
    remediation = finding.get("remediation")
    vrt = map_to_vrt(category, severity)

    dedup_key = (target.lower(), category.lower(), title.lower())
    is_dup = bool(existing_keys and dedup_key in existing_keys)
    has_raw_secret = bool(_RAW_SECRET_RE.search(evidence))

    checks = [
        {"q": "1. Target in scope", "passed": bool(target)},
        {"q": "2. Reproducible command or capture", "passed": bool(repro or evidence)},
        {"q": "3. Independently verified", "passed": status == "VERIFIED" or bool(ev_hash)},
        {"q": "4. Concrete security impact (not INFO)", "passed": severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")},
        {"q": "5. Not a duplicate finding", "passed": not is_dup},
        {"q": "6. Secrets / PII redacted in evidence", "passed": not has_raw_secret},
        {"q": "7. CWE / VRT & remediation present", "passed": bool(vrt["cwe"] and (remediation or category))},
    ]
    passed = sum(1 for c in checks if c["passed"])
    return {
        "ready_to_report": passed == 7,
        "score": f"{passed}/7",
        "passed_count": passed,
        "checks": checks,
        "vrt": vrt,
        "dedup_key": dedup_key,
    }


_SURFACE_SIGNALS: list[tuple[str, int, re.Pattern[str], str]] = [
    ("mcp_endpoint", 35, re.compile(r"(/mcp\b|/sse\b|modelcontextprotocol|tools/list)", re.I), "oniops mcp-audit"),
    ("oauth_oidc_saml", 30, re.compile(r"(/oauth|/oidc|/saml|/\.well-known/openid|sso|login)", re.I), "oniops validate"),
    ("graphql_endpoint", 28, re.compile(r"(/graphql\b|/graphiql\b|introspection)", re.I), "oniops plan"),
    ("admin_route", 26, re.compile(r"(/admin\b|/internal\b|/debug\b|/actuator\b|/metrics\b)", re.I), "oniops plan"),
    ("ssrf_url_param", 24, re.compile(r"[?&](url|uri|callback|webhook|redirect|next|dest|proxy)=", re.I), "oniops validate"),
    ("api_spec", 20, re.compile(r"(/openapi\.json|/swagger|/api-docs|/v[12]/api)", re.I), "oniops assess"),
    ("ai_llm_endpoint", 25, re.compile(r"(/v1/chat/completions|/api/chat|/completions|/agent)", re.I), "oniops agentic-sec"),
    ("file_upload", 18, re.compile(r"(/upload\b|/import\b|/attachment)", re.I), "oniops plan"),
]


def rank_attack_surface(assets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Rank discovered endpoints/services by high-value security-testing priority."""
    ranked: list[dict[str, Any]] = []
    for a in assets or []:
        url = str(a.get("url") or a.get("target") or a.get("path") or "").strip()
        meta = " ".join(str(a.get(k) or "") for k in ("service", "tech", "notes", "title"))
        blob = f"{url} {meta}"
        score = 10
        matched: list[str] = []
        rec = "oniops assess"
        best_w = 0
        for sig_name, weight, pat, cmd in _SURFACE_SIGNALS:
            if pat.search(blob):
                score += weight
                matched.append(sig_name)
                if weight > best_w:
                    best_w = weight
                    rec = cmd
        ranked.append({
            "target": url or meta[:80],
            "priority_score": min(100, score),
            "signals": matched,
            "recommended_next": rec,
        })
    ranked.sort(key=lambda x: (-x["priority_score"], x["target"]))
    return ranked
