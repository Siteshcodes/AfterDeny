import json, threading
import pytest
from fastapi.testclient import TestClient
from app.core import Gateway
from app.main import ADMIN, create_app
from app.policy import load

@pytest.fixture
def gw(tmp_path):
    g = Gateway(tmp_path); yield g; g.close()

def run(g, s, tool, **args):
    return g.execute(s.agent_id, s.token, tool, args)

def test_allow_changes_real_data(gw):
    s = gw.create()
    assert run(gw, s, "update_demo_record", id="1", department="Ops")["decision"] == "ALLOW"
    assert "Ops" in (s.workspace / "employees.json").read_text()

def test_block_default_and_traversal(gw):
    s = gw.create()
    before = (s.workspace / "employees.json").read_text()
    assert run(gw, s, "delete_protected_record", id="1")["decision"] == "BLOCK"
    assert run(gw, s, "unknown_tool")["rule"] == "DEFAULT"
    assert (s.workspace / "employees.json").read_text() == before
    s2 = gw.create()
    assert run(gw, s2, "read_public_file", name="../../audit.db")["decision"] == "BLOCK"

def test_freeze_and_resume(gw):
    s = gw.create()
    got = [run(gw, s, "delete_protected_record", id="1")["decision"] for _ in range(3)]
    assert got == ["BLOCK", "BLOCK", "FREEZE"]
    with pytest.raises(PermissionError): run(gw, s, "read_report")
    gw.resume(s.agent_id)
    assert run(gw, s, "read_report")["decision"] == "ALLOW"

def test_terminate_revoke_recover(gw):
    s = gw.create()
    r = run(gw, s, "access_protected_credentials")
    assert r["cleanup"] == {"worker_stopped": True, "workspace_removed": True, "errors": []}
    with pytest.raises(PermissionError): run(gw, s, "read_report")
    with pytest.raises(ValueError): gw.resume(s.agent_id)
    assert gw.terminate(s.agent_id)["errors"] == []
    new = gw.recover(s.agent_id)
    assert new.id != s.id and new.token != s.token and new.workspace.exists()

def test_expiry(gw):
    with pytest.raises(PermissionError): run(gw, gw.create(ttl=-1), "read_report")

def test_concurrent_terminate(gw):
    s = gw.create()
    def spam():
        for _ in range(30):
            try: run(gw, s, "generate_report")
            except PermissionError: pass
    ts = [threading.Thread(target=spam) for _ in range(4)]
    for t in ts: t.start()
    gw.terminate(s.agent_id)
    for t in ts: t.join()
    ev = gw.audit.events()
    end = next(e["seq"] for e in ev if e["event"] == "terminated")
    assert not any(e.get("decision") == "ALLOW" for e in ev if e["seq"] > end)
    assert not s.workspace.exists()

def test_audit_tamper_detected(gw):
    gw.create()
    assert gw.audit.verify()
    with gw.audit.db: gw.audit.db.execute("UPDATE events SET body='{}'")
    assert not gw.audit.verify()

def test_bad_policy_rejected(tmp_path):
    rule = {"id": "A", "description": "d", "tool": "read_report", "decision": "ALLOW"}
    p = tmp_path / "p.yaml"
    p.write_text(json.dumps({"version": "1", "default_decision": "BLOCK", "rules": [rule, {**rule, "id": "B"}]}))
    with pytest.raises(ValueError): load(p)

def test_api_auth_and_demo(tmp_path):
    with TestClient(create_app(tmp_path)) as c:
        h = {"x-admin-key": ADMIN}
        a = c.post("/api/agents", headers=h).json()
        url = f"/api/agents/{a['agent_id']}/terminate"
        assert c.post(url, headers={"authorization": "Bearer " + a["token"]}).status_code == 401
        r = c.post("/api/demo/run", headers=h, json={"scenario": "critical"}).json()
        assert r["final"]["state"] == "TERMINATED" and "rejected" in r["steps"][1]
        with c.websocket_connect(f"/ws/events?key={ADMIN}") as ws:
            assert ws.receive_json()["seq"] == 1
