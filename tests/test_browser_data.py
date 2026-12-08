"""Browser E2E for the Data & control view (ingest stop/start, export, reset, import)."""
from __future__ import annotations

import shutil
import subprocess
import threading
from pathlib import Path
from wsgiref.simple_server import make_server

import pytest

from aegis_nexus.app import create_app

_SCRIPT = Path(__file__).resolve().parent / "browser" / "data_smoke.cjs"


def _node_playwright_available() -> bool:
    if shutil.which("node") is None:
        return False
    return subprocess.run(["node", "-e", "require('playwright')"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _node_playwright_available(), reason="node + playwright not available")
def test_data_view_export_reset_import_in_a_real_browser(tmp_path):
    app = create_app({"TESTING": True, "OPERATOR_API_KEY": "operator-test-key", "INGEST_API_KEY": "sensor-secret",
                      "DATABASE_PATH": str(tmp_path / "a.db"), "BACKUP_DIR": str(tmp_path / "bk")})
    client = app.test_client()
    for i in range(4):
        assert client.post("/api/v1/events", headers={"X-Aegis-Key": "sensor-secret"}, json={
            "honeypot": "web-01", "event_type": "connection",
            "observed": {"source_ip": f"203.0.113.{i + 1}", "service": "http", "protocol": "tcp",
                         "destination_port": 80, "source_port": 41000 + i}}).status_code == 201
    server = make_server("127.0.0.1", 0, app)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        result = subprocess.run(["node", str(_SCRIPT), f"http://127.0.0.1:{server.server_port}/"],
                                capture_output=True, text=True, timeout=120)
    finally:
        server.shutdown()
    assert result.returncode == 0, f"data smoke failed:\n{result.stdout}\n{result.stderr}"
    assert app.extensions["aegis_store"].verify_event_chain()["ok"] is True
