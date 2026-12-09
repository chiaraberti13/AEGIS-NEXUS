"""Browser E2E: first access via one-time token, command guide search, credentials & configuration."""
from __future__ import annotations

import shutil
import subprocess
import threading
from pathlib import Path
from wsgiref.simple_server import make_server

import pytest

from aegis_nexus import setup_token
from aegis_nexus.app import create_app

_SCRIPT = Path(__file__).resolve().parent / "browser" / "guide_settings_smoke.cjs"


def _node_playwright_available() -> bool:
    if shutil.which("node") is None:
        return False
    return subprocess.run(["node", "-e", "require('playwright')"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _node_playwright_available(), reason="node + playwright not available")
def test_first_access_guide_and_settings_in_a_real_browser(tmp_path):
    app = create_app({"TESTING": False, "OPERATOR_API_KEY": "operator-test-key", "INGEST_API_KEY": "sensor-secret",
                      "DATABASE_PATH": str(tmp_path / "a.db"), "BACKUP_DIR": str(tmp_path / "bk"),
                      "QUARANTINE_DIR": str(tmp_path / "q"), "PCAP_DIR": str(tmp_path / "p")})
    token = setup_token.create(tmp_path / "a.db")
    server = make_server("127.0.0.1", 0, app)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        result = subprocess.run(["node", str(_SCRIPT), f"http://127.0.0.1:{server.server_port}/", token],
                                capture_output=True, text=True, timeout=150)
    finally:
        server.shutdown()
    assert result.returncode == 0, f"guide/settings smoke failed:\n{result.stdout}\n{result.stderr}"
