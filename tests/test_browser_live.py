"""Browser E2E: real capture inside the ingestion strip (install hint without agent, typed confirmation, request queued, stop button)."""
from __future__ import annotations

import shutil
import subprocess
import threading
import time
from pathlib import Path
from wsgiref.simple_server import make_server

import pytest

from aegis_nexus import control_queue
from aegis_nexus.app import create_app

_SCRIPT = Path(__file__).resolve().parent / "browser" / "live_smoke.cjs"


def _node_playwright_available() -> bool:
    if shutil.which("node") is None:
        return False
    return subprocess.run(["node", "-e", "require('playwright')"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _node_playwright_available(), reason="node + playwright not available")
def test_real_capture_in_the_ingestion_strip_in_a_real_browser(tmp_path):
    db = tmp_path / "a.db"
    app = create_app({"TESTING": False, "OPERATOR_API_KEY": "operator-test-key", "INGEST_API_KEY": "sensor-secret",
                      "DATABASE_PATH": str(db), "BACKUP_DIR": str(tmp_path / "bk"),
                      "QUARANTINE_DIR": str(tmp_path / "q"), "PCAP_DIR": str(tmp_path / "p")})
    server = make_server("127.0.0.1", 0, app)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    marker = tmp_path / "beat"

    def agent():  # stands in for the host agent: heartbeat as soon as the browser asks for it
        deadline = time.time() + 120
        while time.time() < deadline:
            if marker.exists():  # the file content is the listen address the agent would report
                control_queue.heartbeat(db, marker.read_text().strip() or "127.0.0.1", "status")
            time.sleep(1)

    threading.Thread(target=agent, daemon=True).start()
    try:
        result = subprocess.run(["node", str(_SCRIPT), f"http://127.0.0.1:{server.server_port}/", "operator-test-key", str(marker)],
                                capture_output=True, text=True, timeout=150)
    finally:
        server.shutdown()
    assert result.returncode == 0, f"live smoke failed:\n{result.stdout}\n{result.stderr}"
    assert control_queue.current_request(db)["action"] == "enable"
