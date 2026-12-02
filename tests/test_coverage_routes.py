"""Routes for coverage + exploration graph (phase 2C)."""
from __future__ import annotations


def test_coverage_and_exploration_routes(cfg_path, tmp_path, monkeypatch):
    import oniops.config as c
    c._CONFIG = None
    import webui
    from oniops.exploration import ExplorationStore

    test_db = tmp_path / "cov.sqlite"
    monkeypatch.setattr(webui, "DB_PATH", test_db)
    webui.init_db()
    webui.ledger = webui.FindingsLedger(test_db)
    webui.ledger.upsert(target_ip="10.0.0.5", port=80, title="Open admin",
                        category="service_exposure", severity="HIGH",
                        status="VERIFIED", evidence="HTTP/1.1 200 OK", repro_cmd=[])
    webui.ledger.upsert(target_ip="10.0.0.9", port=22, title="SSH banner",
                        category="service_exposure", severity="LOW",
                        status="UNCONFIRMED", evidence="OpenSSH", repro_cmd=[])

    st = ExplorationStore(str(test_db))
    g = st.add_node("goal", "assess", assessment="A1", target_ip="10.0.0.5")
    f = st.add_node("finding", "Open admin", assessment="A1",
                    target_ip="10.0.0.5", finding_id=1)
    st.add_edge(g, f, "proves")

    client = webui.app.test_client()

    cov = client.get("/api/coverage")
    assert cov.status_code == 200
    body = cov.get_json()
    assert body["total_findings"] == 2
    tgt = {t["target_ip"]: t for t in body["targets"]}
    assert tgt["10.0.0.5"]["has_verified"] is True
    assert tgt["10.0.0.9"]["has_verified"] is False

    expl = client.get("/api/exploration?assessment=A1")
    assert expl.status_code == 200
    eg = expl.get_json()
    assert len(eg["nodes"]) == 2 and len(eg["edges"]) == 1

    from oniops.traffic import TrafficStore
    TrafficStore(str(test_db)).record_exchange(
        url="http://10.0.0.5/login", target_ip="10.0.0.5", assessment="A1",
        status=200, resp_body="ok")
    tr = client.get("/api/traffic?assessment=A1")
    assert tr.status_code == 200
    assert len(tr.get_json()["captures"]) == 1

    from oniops.approvals import ApprovalLedger
    ApprovalLedger(str(test_db)).evaluate_and_record(
        action="GET /login", method="GET", assessment="A1", target="10.0.0.5")
    ap = client.get("/api/approvals?assessment=A1")
    assert ap.status_code == 200
    assert len(ap.get_json()["decisions"]) == 1

    html = client.get("/").get_data(as_text=True)
    assert 'data-view="coverage"' in html
    assert 'id="view-coverage"' in html
    assert "loadIntel" in html
