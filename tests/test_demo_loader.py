"""AN-06: the demo scenario loader populates a lab instance and flows to a
redacted report, so a new operator reaches a first investigation quickly."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from aegis_nexus.app import create_app
from aegis_nexus.model import normalize_event

_LOADER = Path(__file__).resolve().parent.parent / "scripts" / "load_demo.py"


def _load_demo_module():
    spec = importlib.util.spec_from_file_location("load_demo", _LOADER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


demo = _load_demo_module()


def test_demo_events_are_schema_valid_and_lab_safe():
    events = demo.demo_events()
    assert len(events) >= 10
    for event in events:
        # Must pass the real ingest validator unchanged.
        normalize_event(event)
        ip = event["observed"]["source_ip"]
        # RFC 5737 documentation ranges only — never a routable/real IP.
        assert ip.startswith(("203.0.113.", "198.51.100.")), ip
    blob = json.dumps(events)
    # RFC 2606 lab-only names; no accidental real-looking download hosts.
    assert ".example" in blob or ".invalid" in blob


def _client(tmp_path):
    app = create_app({
        "TESTING": True,
        "DATABASE_PATH": str(tmp_path / "aegis.db"),
        "INGEST_API_KEY": "sensor-secret",
    })
    return app.test_client()


def _ingest(client, event):
    return client.post("/api/v1/events", headers={"X-Aegis-Key": "sensor-secret"}, json=event)


def test_demo_scenario_is_visible_and_flows_to_a_redacted_report(tmp_path):
    client = _client(tmp_path)
    first_event_id = None
    for event in demo.demo_events():
        res = _ingest(client, event)
        assert res.status_code == 201, res.get_data(as_text=True)
        if first_event_id is None:
            first_event_id = res.get_json()["id"]

    # Visible in the default dashboard (not simulation-tagged): the actor IP and
    # a derived indicator from the staging download are both present.
    dash = client.get("/api/v1/dashboard?hours=24").get_json()
    assert dash["totals"]["events"] >= 10
    top_ips = {row["label"] for row in dash["source_ip"]}
    assert "203.0.113.66" in top_ips
    assert dash["iocs"], "staging commands should yield derived IOCs"

    # Create a case, link the first event as evidence, export the shareable report.
    case = client.post("/api/v1/cases", json={
        "title": "Demo SSH intrusion", "summary": "", "status": "open",
        "severity": "high", "tags": ["demo"],
    })
    assert case.status_code in (200, 201), case.get_data(as_text=True)
    case_id = case.get_json()["id"]

    linked = client.post(f"/api/v1/cases/{case_id}/evidence",
                         json={"type": "event", "id": first_event_id})
    assert linked.status_code == 200, linked.get_data(as_text=True)

    internal = client.get(f"/api/v1/reports/case/{case_id}.md?profile=internal")
    shareable = client.get(f"/api/v1/reports/case/{case_id}.md?profile=shareable")
    assert internal.status_code == 200 and shareable.status_code == 200
    internal_body = internal.get_data(as_text=True)
    shareable_body = shareable.get_data(as_text=True)
    # The internal report keeps raw identifiers; the shareable profile masks the
    # operator source IP to its /24 prefix and removes the operator identity.
    assert "127.0.0.1" in internal_body
    assert "127.0.0.1" not in shareable_body
    assert "127.0.0.0/24" in shareable_body
    assert "[redacted-operator]" in shareable_body


def test_simulation_tag_keeps_demo_separable(tmp_path):
    client = _client(tmp_path)
    for event in demo.demo_events():
        event.setdefault("derived", {})["data_mode"] = "simulation"
        assert _ingest(client, event).status_code == 201

    # Hidden from the default dashboard, shown only when simulation is included.
    hidden = client.get("/api/v1/dashboard?hours=24").get_json()
    shown = client.get("/api/v1/dashboard?hours=24&include_simulation=true").get_json()
    assert hidden["totals"]["events"] == 0
    assert shown["totals"]["events"] >= 10
