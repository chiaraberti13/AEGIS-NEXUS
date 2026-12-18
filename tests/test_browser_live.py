"""Browser E2E for one-click real capture, progress, failure, activation and stop.

The fake agent only drives the real queue and reports simulated bind states:
no host services, firewall or actual listeners are changed.
"""
from __future__ import annotations

import shutil
import subprocess
import threading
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
    done = threading.Event()
    performed = []

    def agent():
        bind = "127.0.0.1"
        active = None
        while not done.is_set():
            if marker.exists():
                stage = marker.read_text().strip()
                control_queue.heartbeat(db, bind, "simulated runtime state")
                if not active:
                    active = control_queue.claim(db)
                    if active:
                        performed.append(active["action"])
                        control_queue.progress(db, active["id"], "Preflight: checking collector and safeguards")
                if active and active["action"] == "enable" and stage in {"fail", "success"}:
                    success = stage == "success"
                    bind = "0.0.0.0" if success else "127.0.0.1"
                    control_queue.heartbeat(db, bind, "simulated runtime state")
                    control_queue.finish(db, active["id"], 0 if success else 1,
                                         "Preflight passed" if success else "Preflight failed: firewall")
                    active = None
                if active and active["action"] == "disable" and stage == "stop":
                    bind = "127.0.0.1"
                    control_queue.heartbeat(db, bind, "simulated runtime state")
                    control_queue.finish(db, active["id"], 0, "Restored local state")
                    active = None
            done.wait(0.25)

    thread = threading.Thread(target=agent, daemon=True)
    thread.start()
    try:
        result = subprocess.run(["node", str(_SCRIPT), f"http://127.0.0.1:{server.server_port}/",
                                 "operator-test-key", str(marker)], capture_output=True, text=True, timeout=160)
    finally:
        done.set()
        thread.join(timeout=3)
        server.shutdown()
    assert result.returncode == 0, f"live smoke failed:\n{result.stdout}\n{result.stderr}"
    assert performed == ["enable", "enable", "disable"]
    assert control_queue.current_request(db) is None
    assert control_queue.last_result(db)["ok"] is True
