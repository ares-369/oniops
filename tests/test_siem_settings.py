"""SIEM connection from the Settings page: validated settings, write-only secrets, test before save."""

import os

import yaml

from oniops import siem


def _client(cfg_path, tmp_path, monkeypatch):
    import oniops.config as c
    c._CONFIG = None
    (tmp_path / ".env").write_text("OTHER=1\n")
    monkeypatch.chdir(tmp_path)
    for k in ("ONIOPS_SIEM_API_KEY", "ONIOPS_SIEM_PASSWORD", "ONIOPS_SIEM_CLIENT_SECRET", "ONIOPS_SIEM_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    import webui
    webui._reload_config()
    return webui.app.test_client()


def test_save_settings_and_write_only_secret(cfg_path, tmp_path, monkeypatch):
    client = _client(cfg_path, tmp_path, monkeypatch)
    r = client.post("/api/siem/settings", json={
        "settings": {"type": "elastic", "auth": "api_key", "url": "https://es.lab:9200/", "verify_tls": True,
                     "api_key_env": "ONIOPS_SECRET_KEY"},
        "secret": {"kind": "api_key", "value": "aWQ6c2VjcmV0"}})
    data = r.get_json()
    assert r.status_code == 200 and data["ok"] and data["type"] == "elastic" and data["auth"] == "api_key"
    assert data["secrets_set"]["api_key"] is True and "aWQ6c2VjcmV0" not in r.get_data(as_text=True)
    saved = yaml.safe_load(cfg_path.read_text())["integrations"]["siem"]
    assert saved["url"] == "https://es.lab:9200" and "api_key_env" not in saved      # UI cannot repoint env vars
    env_text = (tmp_path / ".env").read_text()
    assert "ONIOPS_SIEM_API_KEY='aWQ6c2VjcmV0'" in env_text and "OTHER=1" in env_text
    assert oct(os.stat(tmp_path / ".env").st_mode & 0o777) == "0o600"
    g = client.get("/api/siem/settings").get_json()
    assert g["url"] == "https://es.lab:9200" and "aWQ6c2VjcmV0" not in str(g)
    # saving again without a secret keeps the stored one
    client.post("/api/siem/settings", json={"settings": {"type": "elastic", "auth": "api_key", "url": "https://es2:9200"}})
    assert "aWQ6c2VjcmV0" in (tmp_path / ".env").read_text()


def test_invalid_settings_rejected(cfg_path, tmp_path, monkeypatch):
    client = _client(cfg_path, tmp_path, monkeypatch)
    assert client.post("/api/siem/settings", json={"settings": {"type": "nosuch"}}).status_code == 400
    assert client.post("/api/siem/settings", json={"settings": {"type": "elastic", "url": "file:///etc/passwd"}}).status_code == 400
    assert client.post("/api/siem/settings", json={"settings": {"type": "elastic", "url": "https://x"},
                                                   "secret": {"kind": "secret_key", "value": "x"}}).status_code == 400
    assert client.post("/api/siem/settings", json={"settings": {"type": "elastic", "url": "https://x"},
                                                   "secret": {"kind": "api_key", "value": "a\nB=1"}}).status_code == 400


def test_test_before_save_uses_unsaved_secret_only(cfg_path, tmp_path, monkeypatch):
    client = _client(cfg_path, tmp_path, monkeypatch)
    seen = {}

    class R:
        status_code = 200
        text = ""

        def json(self):
            return {"hits": {"hits": []}}

    monkeypatch.setattr(siem.requests, "request", lambda m, u, **kw: seen.update(kw) or R())
    r = client.post("/api/siem/test", json={"settings": {"type": "splunk", "auth": "api_key", "url": "https://s:8089"},
                                            "secret": {"kind": "api_key", "value": "tok123"}}).get_json()
    assert seen["headers"]["Authorization"] == "Bearer tok123"
    assert r["auth"] == "api_key"
    assert "tok123" not in (tmp_path / ".env").read_text() and not os.getenv("ONIOPS_SIEM_API_KEY")


def test_settings_endpoints_are_admin_only():
    from oniops.auth import check_rbac_permission
    for role in ("viewer", "operator"):
        assert check_rbac_permission(role, "POST", "/api/siem/settings")[0] is False
        assert check_rbac_permission(role, "POST", "/api/siem/test")[0] is False
    assert check_rbac_permission("admin", "POST", "/api/siem/settings")[0] is True
    assert check_rbac_permission("viewer", "GET", "/api/siem/settings")[0] is True


def test_unexpected_reply_is_a_clear_error(monkeypatch):
    class Weird:
        status_code = 200

        def json(self):
            return ["not", "a", "search", "reply"]

    monkeypatch.setattr(siem.requests, "request", lambda *a, **k: Weird())
    import pytest
    with pytest.raises(siem.SIEMError, match="unexpected response"):
        siem.get_connector(siem.SIEMSettings.from_dict({"type": "elastic", "url": "https://x"})).test()
