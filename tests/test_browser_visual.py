"""Visual regression for the main views (ROADMAP UX-10).

Opt-in (``AEGIS_VISUAL=1``): pixel baselines depend on the host's fonts and on
the Chromium build, so they are not enforced on every machine. The browser
script compares against ``tests/visual/baseline`` using API responses replayed
from ``tests/visual/api-fixture.json`` and a frozen browser clock; the backend is an
empty app. It skips itself when the installed Chromium major differs from the
one that recorded the baselines.

Regenerate after an intentional UI change, with the "incident" simulation
loaded in a running console (see docs/QA.md):

    AEGIS_OPERATOR_API_KEY=visual-test-operator-key-0123456789abcdef <start app>
    node tests/browser/visual_regression.cjs update http://127.0.0.1:<port>/
"""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
from pathlib import Path
from wsgiref.simple_server import make_server

import pytest

from aegis_nexus.app import create_app

_SCRIPT = Path(__file__).resolve().parent / "browser" / "visual_regression.cjs"


def _node_playwright_available() -> bool:
    if shutil.which("node") is None:
        return False
    probe = subprocess.run(["node", "-e", "require('playwright')"], capture_output=True)
    return probe.returncode == 0


@pytest.mark.skipif(os.environ.get("AEGIS_VISUAL") != "1", reason="opt-in: set AEGIS_VISUAL=1")
@pytest.mark.skipif(not _node_playwright_available(), reason="node + playwright not available")
def test_main_views_match_visual_baselines(tmp_path):
    app = create_app({
        "TESTING": True,
        "DATABASE_PATH": str(tmp_path / "aegis.db"),
        "INGEST_API_KEY": "sensor-secret",
    })
    server = make_server("127.0.0.1", 0, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = subprocess.run(
            ["node", str(_SCRIPT), "compare", f"http://127.0.0.1:{server.server_port}/"],
            capture_output=True, text=True, timeout=300,
            env={**os.environ, "AEGIS_VISUAL_OUT": str(tmp_path / "diff")},
        )
    finally:
        server.shutdown()
    if result.returncode == 3:
        pytest.skip(result.stdout.strip())
    assert result.returncode == 0, f"visual regression failed:\n{result.stdout}\n{result.stderr}"
