"""Tests for C7 deterministic validation engine (oniops.validation)."""

from types import SimpleNamespace

from oniops.scope import Scope
from oniops.validation import ValidationContext, ValidationEngine, ValidationTemplate, default_engine


def _scope():
    return Scope(SimpleNamespace(scope=SimpleNamespace(
        allowed_cidrs=["10.0.0.0/24"], exclude=[], allowed_domains=[], allow_private_only=False
    )))


def test_default_engine_lists_templates():
    eng = default_engine()
    ids = {t["id"] for t in eng.list_templates()}
    assert {"cross_principal_read", "cors_credential_reflection", "callback_observability"} <= ids


def test_scope_blocks_out_of_scope_target():
    eng = default_engine()
    res = eng.run("cors_credential_reflection", ValidationContext(target_url="http://192.168.99.9/api", scope=_scope()))
    assert res.status == "SCOPE_BLOCKED"
    assert res.verified is False


def test_cross_principal_read_verifies_identical_body():
    def fake_get(url, headers=None):
        return {"status": 200, "body": '{"account": 42, "balance": 100}'}

    eng = default_engine()
    ctx = ValidationContext(
        target_url="http://10.0.0.10/api/accounts/42",
        scope=_scope(),
        params={"owner_auth": "Bearer A", "peer_auth": "Bearer B"},
        http_get=fake_get,
    )
    res = eng.run("cross_principal_read", ctx)
    assert res.status == "VERIFIED"
    assert res.verified is True
    assert len(res.evidence_sha256) == 64


def test_cors_credential_reflection_verifies():
    def fake_get(url, headers=None):
        return {
            "status": 200,
            "headers": {
                "Access-Control-Allow-Origin": (headers or {}).get("Origin", ""),
                "Access-Control-Allow-Credentials": "true",
            },
        }

    eng = default_engine()
    res = eng.run(
        "cors_credential_reflection",
        ValidationContext(target_url="http://10.0.0.10/api", scope=_scope(), http_get=fake_get),
    )
    assert res.status == "VERIFIED"


def test_cleanup_runs_even_when_execute_raises():
    cleaned = []
    tpl = ValidationTemplate(
        id="failing_probe",
        name="Failing Probe",
        category="test",
        description="Raises inside execute",
        preconditions=[],
        execute_fn=lambda ctx: (_ for _ in ()).throw(RuntimeError("boom")),
        verify_fn=lambda ctx, ev: (False, "never"),
        cleanup_fn=lambda ctx, ev: cleaned.append("done"),
    )
    eng = ValidationEngine([tpl])
    res = eng.run("failing_probe", ValidationContext(target_url="http://10.0.0.10/test", scope=_scope()))
    assert res.status == "ERROR"
    assert cleaned == ["done"]
