"""Browser regression for the redesigned Attack Map (IN-05): real base map, clustering,
tooltip/detail/heatmap/replay, empty and GeoIP-off states, mobile reflow, no external requests.
Synthetic, documentation-range data only; coordinates are fixture enrichment for well-known cities."""
from __future__ import annotations

import os
import shutil
import subprocess
import threading
from pathlib import Path
from wsgiref.simple_server import make_server

import pytest

from aegis_nexus.app import create_app
from aegis_nexus.model import normalize_event
from aegis_nexus.store import Store

_SCRIPT = Path(__file__).resolve().parent / "browser" / "map_smoke.cjs"

# (lat, lon, ISO country, events, severity) — fixture "origins"; not real attackers.
ORIGINS = [
    (51.51, -0.13, "GB", 14, "high"), (48.86, 2.35, "FR", 6, "medium"), (52.52, 13.40, "DE", 4, "low"),
    (40.71, -74.01, "US", 30, "critical"), (37.77, -122.42, "US", 9, "medium"), (-23.55, -46.63, "BR", 5, "low"),
    (35.68, 139.69, "JP", 11, "high"), (-33.87, 151.21, "AU", 3, "info"), (19.08, 72.88, "IN", 8, "medium"),
    (-26.20, 28.05, "ZA", 2, "low"), (55.76, 37.62, "RU", 12, "high"), (1.35, 103.82, "SG", 7, "medium"),
]


def _node_playwright_available() -> bool:
    if shutil.which("node") is None:
        return False
    return subprocess.run(["node", "-e", "require('playwright')"], capture_output=True).returncode == 0


def _event(ip, severity, geo=None):
    event = normalize_event({
        "honeypot": "ssh-decoy-01", "event_type": "command", "severity": severity,
        "observed": {"source_ip": ip, "service": "ssh", "protocol": "tcp", "destination_port": 22, "command": "id"},
    })
    if geo:
        event["enrichment"] = {"geo": {"source": "fixture", "observed_at": event["timestamp"], "data": geo}}
    return event


def _serve(app):
    server = make_server("127.0.0.1", 0, app)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.mark.skipif(not _node_playwright_available(), reason="node + playwright not available")
def test_attack_map_browser_smoke(tmp_path):
    def build(name):
        path = str(tmp_path / f"{name}.db")
        return path, create_app({"TESTING": True, "DATABASE_PATH": path, "INGEST_API_KEY": "sensor-secret"})

    data_path, data_app = build("data")
    store = Store(data_path)
    n = 0
    for lat, lon, country, count, severity in ORIGINS:
        for i in range(count):
            n += 1
            ip = f"203.0.113.{(n % 250) + 1}" if i % 2 else f"198.51.100.{(n % 250) + 1}"
            event = _event(ip, severity, {"country": country, "latitude": lat, "longitude": lon, "accuracy_radius_km": 50})
            store.ingest(event, collector_received_at=event["timestamp"])
    _, empty_app = build("empty")
    private_path, private_app = build("private")
    private_store = Store(private_path)
    for i in range(3):
        event = _event(f"10.0.0.{i + 1}", "low")
        private_store.ingest(event, collector_received_at=event["timestamp"])

    servers = [_serve(a) for a in (data_app, empty_app, private_app)]
    urls = [f"http://127.0.0.1:{s.server_port}/" for s in servers]
    args = ["node", str(_SCRIPT), *urls]
    if os.environ.get("AEGIS_SHOT_DIR"):
        args.append(os.environ["AEGIS_SHOT_DIR"])
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=240)
    finally:
        for s in servers:
            s.shutdown()
    assert result.returncode == 0, f"map smoke failed:\n{result.stdout}\n{result.stderr}"
