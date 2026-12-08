"""Behavioural tests for routes the audit census found without any reference."""

from aegis_nexus.app import create_app


def _client(tmp_path):
    return create_app({"TESTING": True, "DATABASE_PATH": str(tmp_path / "a.db"), "INGEST_API_KEY": "k"}).test_client()


def test_detection_config_status_lists_rules(tmp_path):
    body = _client(tmp_path).get("/api/v1/detections/config").get_json()
    assert isinstance(body, dict) and body


def test_case_evidence_can_be_added_then_removed(tmp_path):
    c = _client(tmp_path)
    ev = c.post("/api/v1/events", headers={"X-Aegis-Key": "k"}, json={
        "honeypot": "ssh-1", "event_type": "command",
        "observed": {"source_ip": "203.0.113.77", "service": "ssh", "protocol": "tcp", "destination_port": 22,
                     "command": "id"}}).get_json()["id"]
    case = c.post("/api/v1/cases", json={"title": "gap", "severity": "low"}).get_json()["id"]
    added = c.post(f"/api/v1/cases/{case}/evidence", json={"type": "event", "id": ev})
    assert added.status_code in (200, 201), added.get_data(as_text=True)
    rows = c.get(f"/api/v1/cases/{case}").get_json()["evidence"]
    assert len(rows) == 1
    row_id = rows[0]["id"]
    removed = c.delete(f"/api/v1/cases/{case}/evidence/{row_id}")
    assert removed.status_code in (200, 204)
    assert c.get(f"/api/v1/cases/{case}").get_json()["evidence"] == []
