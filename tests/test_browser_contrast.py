from __future__ import annotations

import shutil
import subprocess
import threading
from pathlib import Path
from wsgiref.simple_server import make_server

import pytest

from aegis_nexus.app import create_app

_SCRIPT = Path(__file__).resolve().parent / "browser" / "contrast_smoke.cjs"


def _node_playwright_available() -> bool:
    if shutil.which("node") is None:
        return False
    probe = subprocess.run(["node", "-e", "require('playwright')"], capture_output=True)
    return probe.returncode == 0


@pytest.mark.skipif(not _node_playwright_available(), reason="node + playwright not available")
def test_design_system_text_meets_wcag_aa_contrast(tmp_path):
    # AN-07 / WCAG 2.2 AA 1.4.3: the console's design-system text tokens meet the
    # 4.5:1 (normal) / 3:1 (large) contrast thresholds against their effective
    # background. The small 10px secondary labels sit closest to the threshold.
    app = create_app({
        "TESTING": True,
        "DATABASE_PATH": str(tmp_path / "aegis.db"),
        "INGEST_API_KEY": "sensor-secret",
    })
    client = app.test_client()
    client.post(
        "/api/v1/events",
        headers={"X-Aegis-Key": "sensor-secret"},
        json={"honeypot": "ssh-1", "event_type": "command",
              "observed": {"source_ip": "203.0.113.5", "service": "ssh", "protocol": "tcp",
                           "destination_port": 22, "command": "whoami"}},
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
    assert result.returncode == 0, f"browser contrast smoke failed:\n{result.stdout}\n{result.stderr}"
