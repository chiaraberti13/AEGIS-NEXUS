"""IN-22(f): every view x 320/390/768/1280 px x IT/EN — reflow, clipping and 24 px touch targets."""

from __future__ import annotations

import shutil
import subprocess
import threading
from pathlib import Path
from wsgiref.simple_server import WSGIRequestHandler, make_server

import pytest

from aegis_nexus.app import create_app

_SCRIPT = Path(__file__).resolve().parent / "browser" / "viewport_matrix_smoke.cjs"


def _node_playwright_available() -> bool:
    if shutil.which("node") is None:
        return False
    return subprocess.run(["node", "-e", "require('playwright')"], capture_output=True).returncode == 0


class _Quiet(WSGIRequestHandler):
    def log_message(self, *_args):
        pass


@pytest.mark.skipif(not _node_playwright_available(), reason="node + playwright not available")
def test_every_view_fits_every_viewport_with_usable_targets(tmp_path):
    app = create_app({"TESTING": True, "DATABASE_PATH": str(tmp_path / "aegis.db"), "INGEST_API_KEY": "sensor-secret"})
    client = app.test_client()
    for i in range(6):
        client.post(
            "/api/v1/events",
            headers={"X-Aegis-Key": "sensor-secret"},
            json={"honeypot": "ssh-1", "event_type": "command",
                  "observed": {"source_ip": f"203.0.113.{i + 5}", "service": "ssh", "protocol": "tcp",
                               "destination_port": 22, "command": "whoami"}},
        )
    server = make_server("127.0.0.1", 0, app, handler_class=_Quiet)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        result = subprocess.run(["node", str(_SCRIPT), f"http://127.0.0.1:{server.server_port}/"],
                                capture_output=True, text=True, timeout=280)
    finally:
        server.shutdown()
    assert result.returncode == 0, f"viewport matrix failed:\n{result.stdout}\n{result.stderr}"
