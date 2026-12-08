"""Simulation data must never leak into real views, and removal must preserve real telemetry."""

from pathlib import Path

import pytest

from aegis_nexus.app import create_app

MARKERS = ("aegis-simulation", "sim_", "case_sim_", "[SIM]", "AEGIS-SIM", '"data_mode": "simulation"',
           '"data_mode":"simulation"')
SKIP_ROUTES = {"/api/v1/simulation", "/api/v1/data/export"}  # binary download, covered by test_data_admin


@pytest.fixture()
def client(tmp_path):
    app = create_app({"TESTING": True, "DATABASE_PATH": str(tmp_path / "a.db"), "INGEST_API_KEY": "secret"})
    c = app.test_client()
    c.app_obj = app
    return c


def _real_event(client, ip="203.0.113.9", command="wget http://example.invalid/real"):
    r = client.post("/api/v1/events", headers={"X-Aegis-Key": "secret"}, json={
        "honeypot": "ssh-decoy-01", "event_type": "command",
        "observed": {"source_ip": ip, "service": "ssh", "protocol": "tcp", "destination_port": 22,
                     "command": command}})
    assert r.status_code == 201, r.get_json()
    return r.get_json()["id"]


def _static_get_routes(app):
    for rule in app.url_map.iter_rules():
        if "GET" in rule.methods and not rule.arguments and rule.rule.startswith("/api/") \
                and rule.rule not in SKIP_ROUTES and "stream" not in rule.rule:
            yield rule.rule


def _body(client, path, query=""):
    r = client.get(path + query)
    return r.status_code, r.get_data(as_text=True)


def test_load_reports_status_and_is_deterministic(client):
    r = client.post("/api/v1/simulation", json={"state": "normal", "seed": 5})
    assert r.status_code == 201
    first = r.get_json()["status"]
    assert first["events"] > 150 and first["sessions"] > 20 and first["cases"] >= 3 and first["alerts"] > 0
    again = client.post("/api/v1/simulation", json={"state": "normal", "seed": 5}).get_json()["status"]
    assert again["events"] == first["events"], "regenerate replaces, never duplicates"


def test_invalid_state_rejected(client):
    assert client.post("/api/v1/simulation", json={"state": "nope"}).status_code == 422


def test_no_route_leaks_simulation_by_default(client):
    _real_event(client)
    client.post("/api/v1/simulation", json={})
    leaks = []
    for path in _static_get_routes(client.app_obj):
        status, body = _body(client, path)
        if status >= 500:
            leaks.append((path, f"HTTP {status}"))
        elif any(m in body for m in MARKERS):
            leaks.append((path, "marker"))
    assert not leaks, leaks


def test_include_simulation_exposes_it_on_core_views(client):
    client.post("/api/v1/simulation", json={})
    for path in ("/api/v1/events", "/api/v1/sessions", "/api/v1/alerts", "/api/v1/cases"):
        _, body = _body(client, path, "?include_simulation=true&limit=500")
        assert any(m in body for m in MARKERS), path
        _, plain = _body(client, path, "?limit=500")
        assert not any(m in plain for m in MARKERS), path


def test_dashboard_include_simulation_coherent(client):
    real_id = _real_event(client)
    base = client.get("/api/v1/dashboard").get_json()
    client.post("/api/v1/simulation", json={})
    assert client.get("/api/v1/dashboard").get_json()["totals"]["events"] == base["totals"]["events"]
    with_sim = client.get("/api/v1/dashboard?include_simulation=true").get_json()
    assert with_sim["totals"]["events"] > base["totals"]["events"]
    assert real_id


def test_remove_preserves_real_data_and_chain(client):
    real_id = _real_event(client)
    before = client.get("/api/v1/events").get_json()
    client.post("/api/v1/simulation", json={})
    removed = client.delete("/api/v1/simulation").get_json()
    assert removed["removed"]["events"] > 100
    assert removed["status"]["events"] == 0 and removed["status"]["cases"] == 0
    after = client.get("/api/v1/events").get_json()
    assert [e["id"] for e in after["items"]] == [e["id"] for e in before["items"]] == [real_id]
    assert client.app_obj.extensions["aegis_store"].verify_event_chain()["ok"] is True


def test_simulation_events_stay_outside_hash_chain(client):
    _real_event(client)
    client.post("/api/v1/simulation", json={})
    store = client.app_obj.extensions["aegis_store"]
    assert store.verify_event_chain()["ok"] is True
    assert store.verify_event_chain()["records_verified"] == 1


def test_diag_sim_summary_labels_real_vs_simulated():
    import subprocess
    import sys
    out = subprocess.run(
        [sys.executable, "scripts/aegis_diag.py", "--lang", "en", "sim-summary"],
        input='{"status": {"events": 3, "sessions": 2, "alerts": 1, "cases": 1, "real_events": 9}}',
        capture_output=True, text=True, check=True,
    ).stdout
    assert "SIMULATION: events=3" in out and "real_events=9" in out


def test_tick_adds_only_simulation_events_and_is_capped(client):
    real = _real_event(client)
    client.post("/api/v1/simulation", json={"state": "quiet"})
    before = client.get("/api/v1/simulation").get_json()["events"]
    res = client.post("/api/v1/simulation/tick", json={"count": 6}).get_json()
    assert res["added"] == 6 and res["status"]["events"] == before + 6
    assert [e["id"] for e in client.get("/api/v1/events").get_json()["items"]] == [real]
    from aegis_nexus import simulation
    simulation.MAX_SIM_EVENTS = before  # force the cap
    try:
        assert client.post("/api/v1/simulation/tick", json={}).get_json()["capped"] is True
    finally:
        simulation.MAX_SIM_EVENTS = 5000


def test_stream_autoloads_once_streams_and_stops_after_remove(tmp_path, monkeypatch):
    import time

    from aegis_nexus import simulation
    monkeypatch.setenv("AEGIS_SIMULATION_AUTOLOAD", "1")
    app = create_app({"TESTING": True, "DATABASE_PATH": str(tmp_path / "s.db"), "INGEST_API_KEY": "secret"})
    assert simulation.start_stream(app, interval=0.2, count=5)
    c = app.test_client()
    deadline = time.time() + 20
    while time.time() < deadline and c.get("/api/v1/simulation").get_json()["events"] < 150:
        time.sleep(0.2)
    first = c.get("/api/v1/simulation").get_json()["events"]
    assert first > 100, "fresh empty collector autoloads the simulation"
    time.sleep(1.5)
    assert c.get("/api/v1/simulation").get_json()["events"] > first, "stream keeps adding events with no command"
    c.delete("/api/v1/simulation")
    time.sleep(1.2)
    assert c.get("/api/v1/simulation").get_json()["events"] == 0, "explicit remove stops the stream and is not undone"
    # Real telemetry is never touched by the stream.
    assert c.get("/api/v1/events").get_json()["items"] == []


def test_pause_and_resume_are_reported_and_audited(client):
    client.post("/api/v1/simulation", json={"state": "quiet"})
    assert client.get("/api/v1/simulation").get_json()["paused"] is False
    assert client.post("/api/v1/simulation/pause").get_json() == {"paused": True}
    assert client.get("/api/v1/simulation").get_json()["paused"] is True
    assert client.post("/api/v1/simulation/resume").get_json() == {"paused": False}
    assert client.get("/api/v1/simulation").get_json()["paused"] is False


def test_autonomous_simulation_is_off_by_default(tmp_path, monkeypatch):
    import time

    from aegis_nexus import simulation
    monkeypatch.delenv("AEGIS_SIMULATION_AUTOLOAD", raising=False)
    monkeypatch.delenv("AEGIS_SIMULATION_STREAM", raising=False)
    app = create_app({"TESTING": True, "DATABASE_PATH": str(tmp_path / "s.db"), "INGEST_API_KEY": "secret"})
    assert simulation.start_stream(app, interval=0.2, count=5)
    time.sleep(1.5)
    assert app.test_client().get("/api/v1/simulation").get_json()["events"] == 0


def test_map_redraw_signature_tracks_unmapped_counts():
    """Regression: the empty-state overlay (221) drifted from the badge (279) because only points were compared."""
    source = (Path(__file__).resolve().parents[1] / "src/aegis_nexus/static/map.js").read_text()
    assert "(unmapped.events || 0)" in source.split("const signature", 1)[1].split("\n", 1)[0]


def test_every_registered_detection_rule_fires_on_the_simulation(client):
    """All rules registered at runtime (any future count) must be demonstrated by the complete simulation."""
    client.post("/api/v1/simulation", json={"state": "incident"})
    cfg = client.get("/api/v1/detections/config").get_json()
    rules = set((cfg.get("rules") or {}).keys())
    alerts = client.get("/api/v1/alerts?include_simulation=1&limit=500").get_json()
    fired = {a.get("rule_id") for a in alerts.get("items", [])}
    assert rules, "rule registry must be readable"
    # Rules that need operator-supplied secrets are demonstrated with the simulation-only fixture token.
    assert "honeytoken_reuse" in fired
    assert not (rules - fired), f"rules never fired: {sorted(rules - fired)}"
