from __future__ import annotations

import shutil
import subprocess
import threading
from pathlib import Path
from wsgiref.simple_server import make_server

import pytest

from aegis_nexus.app import create_app

_SCRIPT = Path(__file__).resolve().parent / "browser" / "sr_semantics_smoke.cjs"


def _node_playwright_available() -> bool:
    if shutil.which("node") is None:
        return False
    probe = subprocess.run(["node", "-e", "require('playwright')"], capture_output=True)
    return probe.returncode == 0


@pytest.mark.skipif(not _node_playwright_available(), reason="node + playwright not available")
def test_console_exposes_screen_reader_semantics(tmp_path):
    # AN-07: the semantics a screen reader consumes — accessible names on every
    # control, role=img named charts, nav/main/banner landmarks, a live region
    # for dynamic status, and a zoom-permitting viewport (WCAG 2.2 AA 1.4.4).
    # Actual assistive-technology testing still needs a human; this guards the
    # machine-checkable invariants.
    app = create_app({
        "TESTING": True,
        "DATABASE_PATH": str(tmp_path / "aegis.db"),
        "INGEST_API_KEY": "sensor-secret",
    })
    client = app.test_client()
    for i in range(6):
        client.post(
            "/api/v1/events",
            headers={"X-Aegis-Key": "sensor-secret"},
            json={"honeypot": "ssh-1", "event_type": "command",
                  "observed": {"source_ip": f"203.0.113.{i + 1}", "service": "ssh",
                               "protocol": "tcp", "destination_port": 22, "command": "whoami"}},
        )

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
    assert result.returncode == 0, f"browser screen-reader semantics smoke failed:\n{result.stdout}\n{result.stderr}"
