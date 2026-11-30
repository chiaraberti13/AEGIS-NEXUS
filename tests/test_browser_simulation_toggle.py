from __future__ import annotations

import shutil
import subprocess
import threading
from pathlib import Path
from wsgiref.simple_server import make_server

import pytest

from aegis_nexus.app import create_app

_SCRIPT = Path(__file__).resolve().parent / "browser" / "simulation_toggle_smoke.cjs"


def _node_playwright_available() -> bool:
    if shutil.which("node") is None:
        return False
    probe = subprocess.run(["node", "-e", "require('playwright')"], capture_output=True)
    return probe.returncode == 0


@pytest.mark.skipif(not _node_playwright_available(), reason="node + playwright not available")
def test_simulation_toggle_includes_demo_data_in_dashboard(tmp_path):
    # AN-06: the topbar "Simulation data" toggle makes derived.data_mode=simulation
    # events (seeded here) count in the dashboard, which excludes them by default.
    app = create_app({
        "TESTING": True,
        "DATABASE_PATH": str(tmp_path / "aegis.db"),
        "INGEST_API_KEY": "sensor-secret",
    })
    client = app.test_client()
    for i in range(6):
        res = client.post(
            "/api/v1/events",
            headers={"X-Aegis-Key": "sensor-secret"},
            json={"honeypot": "ssh-1", "event_type": "command",
                  "derived": {"data_mode": "simulation"},
                  "observed": {"source_ip": f"203.0.113.{i + 1}", "service": "ssh",
                               "protocol": "tcp", "destination_port": 22, "command": "whoami"}},
        )
        assert res.status_code == 201

    server = make_server("127.0.0.1", 0, app)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = subprocess.run(
            ["node", str(_SCRIPT), f"http://127.0.0.1:{port}/"],
            capture_output=True, text=True, timeout=120,
        )
    finally:
        server.shutdown()
    assert result.returncode == 0, f"browser simulation toggle smoke failed:\n{result.stdout}\n{result.stderr}"
