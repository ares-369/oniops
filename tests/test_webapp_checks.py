"""Tests for C2-C5 web/API/auth security analyzers (oniops.webapp_checks)."""

import base64
import json

from oniops import webapp_checks as wc


def _make_jwt(header: dict, payload: dict, sig: str = "sig") -> str:
    def _enc(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{_enc(header)}.{_enc(payload)}.{sig}"


def test_business_logic_checks():
    exchanges = [
        {
            "method": "POST",
            "url": "https://shop.lab/api/checkout",
            "status": 200,
            "req_headers": "Content-Type: application/json",
            "req_body": '{"quantity": -5, "item_id": 1}',
        }
    ]
    res = wc.audit_business_logic_flow(exchanges)
    ids = {f["id"] for f in res["findings"]}
    assert "bizlogic_negative_value_accepted" in ids
    assert "bizlogic_missing_idempotency_key" in ids


def test_http_exchange_analyzers():
    exchanges = [
        {
            "method": "POST",
            "url": "https://app.lab/fetch?callback=http://169.254.169.254/latest",
            "req_headers": "Cookie: sid=abc\nTransfer-Encoding: chunked\nContent-Length: 10",
            "req_body": "data=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==",
            "resp_body": "",
        }
    ]
    res = wc.audit_http_exchanges(exchanges)
    ids = {f["id"] for f in res["findings"]}
    assert "web_csrf_missing_token" in ids
    assert "web_ssrf_url_parameter" in ids
    assert "web_http_smuggling_te_cl_conflict" in ids
    assert "web_unsafe_deserialization_marker" in ids


def test_auth_auditors_jwt_oidc_saml():
    tok = _make_jwt({"alg": "none", "kid": "../../etc/passwd", "jku": "http://evil/jwks.json"}, {"sub": "u1"}, sig="")
    jres = wc.audit_jwt(tok)
    jids = {f["id"] for f in jres["findings"]}
    assert "jwt_alg_none" in jids
    assert "jwt_empty_signature" in jids
    assert "jwt_kid_path_traversal" in jids
    assert "jwt_remote_jku" in jids
    assert "jwt_missing_exp" in jids

    ores = wc.audit_oauth_oidc_config({
        "issuer": "http://idp.example.com",
        "response_types_supported": ["code", "token"],
        "code_challenge_methods_supported": ["plain"],
        "redirect_uris": ["https://app.example.com/*"],
    })
    oids = {f["id"] for f in ores["findings"]}
    assert "oidc_implicit_flow_enabled" in oids
    assert "oidc_missing_pkce_s256" in oids
    assert "oidc_plaintext_endpoint" in oids
    assert "oauth_wildcard_redirect_uri" in oids

    sres = wc.audit_saml_xml("<samlp:Response><Algorithm>http://www.w3.org/2000/09/xmldsig#sha1</Algorithm></samlp:Response>")
    sids = {f["id"] for f in sres["findings"]}
    assert "saml_missing_signature" in sids
    assert "saml_weak_sha1" in sids
    assert "saml_missing_not_on_or_after" in sids


def test_graphql_and_grpc_auditors():
    gres = wc.audit_graphql_schema({
        "__schema": {
            "mutationType": {"name": "Mutation"},
            "types": [{"name": "Mutation", "fields": [{"name": "deleteUser"}, {"name": "updateBio"}]}],
        }
    })
    gids = {f["id"] for f in gres["findings"]}
    assert "graphql_introspection_enabled" in gids
    assert "graphql_sensitive_mutation_exposed" in gids

    rres = wc.audit_grpc_config({"tls": False, "reflection_enabled": True})
    rids = {f["id"] for f in rres["findings"]}
    assert rids == {"grpc_plaintext_transport", "grpc_reflection_enabled", "grpc_missing_auth_interceptor"}
