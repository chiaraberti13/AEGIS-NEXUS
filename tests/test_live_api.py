"""Real-capture API: needs an online host agent, typed confirmation for exposure, single request at a time."""
from aegis_nexus import control_queue
from aegis_nexus.app import create_app

OP = {"X-Aegis-Operator-Key": "o" * 40}


def _app(tmp_path):
    return create_app({"TESTING": True, "DATABASE_PATH": str(tmp_path / "d.db"), "BACKUP_DIR": str(tmp_path / "b"),
                       "INGEST_API_KEY": "s", "OPERATOR_API_KEY": "o" * 40,
                       "QUARANTINE_DIR": str(tmp_path / "q"), "PCAP_DIR": str(tmp_path / "p")})


def test_requires_operator_key(tmp_path):
    c = _app(tmp_path).test_client()
    assert c.get("/api/v1/live").status_code == 401
    assert c.post("/api/v1/live/request", json={"action": "check"}).status_code == 401


def test_without_agent_nothing_can_be_requested(tmp_path):
    c = _app(tmp_path).test_client()
    state = c.get("/api/v1/live", headers=OP).get_json()
    assert state["agent"]["seen"] is False and state["exposure"]["exposed"] is None and state["request"] is None
    refused = c.post("/api/v1/live/request", headers=OP, json={"action": "disable"})
    assert refused.status_code == 409 and refused.get_json()["error"] == "agent_offline"


def test_validation_confirmation_and_single_slot(tmp_path):
    app = _app(tmp_path)
    c = app.test_client()
    control_queue.heartbeat(tmp_path / "d.db", "127.0.0.1", "status")
    assert c.get("/api/v1/live", headers=OP).get_json()["exposure"]["exposed"] is False
    assert c.post("/api/v1/live/request", headers=OP, json={"action": "rm -rf /"}).status_code == 422
    no_confirm = c.post("/api/v1/live/request", headers=OP, json={"action": "enable"})
    assert no_confirm.status_code == 422 and no_confirm.get_json()["error"] == "confirmation_required"
    assert c.post("/api/v1/live/request", headers=OP, json={"action": "enable", "confirm": "nope"}).status_code == 422
    ok = c.post("/api/v1/live/request", headers=OP, json={"action": "enable", "confirm": "EXPOSE"})
    assert ok.status_code == 202 and ok.get_json()["state"] == "pending"
    busy = c.post("/api/v1/live/request", headers=OP, json={"action": "disable"})
    assert busy.status_code == 409 and busy.get_json()["error"] == "busy"
    assert c.get("/api/v1/live", headers=OP).get_json()["request"]["action"] == "enable"
    # the agent reports back: the result is shown and the slot is free again
    claimed = control_queue.claim(tmp_path / "d.db")
    control_queue.finish(tmp_path / "d.db", claimed["id"], 0, "ok")
    control_queue.heartbeat(tmp_path / "d.db", "0.0.0.0", "exposed")
    state = c.get("/api/v1/live", headers=OP).get_json()
    assert state["request"] is None and state["last_result"]["ok"] is True and state["exposure"]["exposed"] is True
    assert c.post("/api/v1/live/request", headers=OP, json={"action": "disable"}).status_code == 202


def test_disable_and_check_need_no_confirmation_and_are_audited(tmp_path):
    c = _app(tmp_path).test_client()
    control_queue.heartbeat(tmp_path / "d.db", "0.0.0.0", "")
    assert c.post("/api/v1/live/request", headers=OP, json={"action": "check"}).status_code == 202
    assert "live.request" in c.get("/api/v1/audit", headers=OP).get_data(as_text=True)


def test_runtime_unknown_or_active_refuses_enable(tmp_path):
    c = _app(tmp_path).test_client()
    db = tmp_path / "d.db"
    for bind, expected in (("unknown", "state_unknown"), ("0.0.0.0", "already_exposed")):
        control_queue.heartbeat(db, bind, "status")
        req = c.post("/api/v1/live/request", headers=OP, json={"action": "enable", "confirm": "EXPOSE"})
        assert req.status_code == 409 and req.get_json()["error"] == expected
    control_queue.heartbeat(db, "127.0.0.1", "status", now=0)
    assert c.get("/api/v1/live", headers=OP).get_json()["exposure"]["exposed"] is None


def test_progress_is_visible_in_the_live_state(tmp_path):
    c = _app(tmp_path).test_client()
    db = tmp_path / "d.db"
    control_queue.heartbeat(db, "127.0.0.1", "status")
    req = c.post("/api/v1/live/request", headers=OP, json={"action": "enable", "confirm": "EXPOSE"}).get_json()
    control_queue.claim(db)
    control_queue.progress(db, req["id"], "Compose checked")
    assert c.get("/api/v1/live", headers=OP).get_json()["request"]["output"] == "Compose checked"
