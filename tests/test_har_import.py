"""Tests for C1 HAR/session import and TOTP helper (oniops.har_import)."""

import json
from types import SimpleNamespace

from oniops.har_import import audit_storage_state, generate_totp, import_har_to_traffic_store
from oniops.scope import Scope
from oniops.traffic import TrafficStore


def test_import_har_enforces_scope_and_redacts_secrets(tmp_path):
    store = TrafficStore(tmp_path / "traffic.sqlite")
    scope = Scope(SimpleNamespace(scope=SimpleNamespace(allowed_cidrs=["10.0.0.0/24"], exclude=[], allowed_domains=[], allow_private_only=False)))
    har = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "http://10.0.0.50/api/orders",
                        "headers": [{"name": "Authorization", "value": "Bearer super-secret-jwt-123456"}],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {"text": '{"orders":[1,2]}'},
                    },
                },
                {
                    "request": {"method": "GET", "url": "http://192.168.99.10/external"},
                    "response": {"status": 200, "headers": [], "content": {"text": "out of scope"}},
                },
            ],
        }
    }
    res = import_har_to_traffic_store(har, store, scope=scope, assessment="A-1")
    assert res["imported"] == 1
    assert res["skipped_out_of_scope"] == 1
    cap = store.get_capture(res["imported_ids"][0])
    assert cap is not None
    assert "super-secret-jwt-123456" not in cap["req_headers"]
    assert cap["url"] == "http://10.0.0.50/api/orders"


def test_audit_storage_state_flags_insecure_cookies_and_local_storage(tmp_path):
    state = {
        "cookies": [
            {"name": "session_id", "value": "secret", "domain": "app.local", "httpOnly": False, "secure": False, "sameSite": "None"},
            {"name": "theme", "value": "dark", "domain": "app.local", "httpOnly": False, "secure": False, "sameSite": "Lax"},
        ],
        "origins": [
            {"origin": "https://app.local", "localStorage": [{"name": "access_token", "value": "eyJ..."}]},
        ],
    }
    p = tmp_path / "state.json"
    p.write_text(json.dumps(state), encoding="utf-8")
    res = audit_storage_state(p, target_origin="https://app.local")
    ids = {f["id"] for f in res["findings"]}
    assert "cookie_missing_httponly" in ids
    assert "cookie_missing_secure" in ids
    assert "cookie_samesite_none" in ids
    assert "token_in_local_storage" in ids
    assert "eyJ..." not in json.dumps(res)


def test_generate_totp_rfc6238_vector():
    # RFC 6238 SHA-1 test secret "12345678901234567890" -> base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert generate_totp(secret, timestamp=59, digits=8) == "94287082"
    assert len(generate_totp(secret, timestamp=1111111109, digits=6)) == 6
