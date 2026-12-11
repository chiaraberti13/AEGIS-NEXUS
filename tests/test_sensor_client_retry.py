"""SensorClient.emit: one retry for transient collector failures, never more (IN-22 soak finding)."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from aegis_nexus.sensors.client import SensorClient


class _Collector:
    """Tiny HTTP server answering from a script: 'reset' | 'ok' | 'dup' | 'replay' | <status int>."""

    def __init__(self, script):
        self.script = list(script)
        self.requests: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):  # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                outer.requests.append({"nonce": self.headers.get("X-Aegis-Nonce"), "id": json.loads(body)["id"]})
                step = outer.script.pop(0) if outer.script else "ok"
                if step == "reset":
                    self.connection.close()  # no HTTP answer at all: the client sees a dropped connection
                    return
                status, payload = {
                    "ok": (201, {"id": "x"}),
                    "dup": (409, {"error": "duplicate_event"}),
                    "replay": (409, {"error": "sensor_replay_rejected"}),
                }.get(step, (step, {"error": "storage_busy"}) if isinstance(step, int) else (500, {}))
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/api/v1/events"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def make_client(monkeypatch):
    collectors: list[_Collector] = []

    def factory(script):
        collector = _Collector(script)
        collectors.append(collector)
        monkeypatch.setenv("AEGIS_COLLECTOR_URL", collector.url)
        monkeypatch.setenv("AEGIS_SENSOR_API_KEY", "k" * 32)
        monkeypatch.setenv("AEGIS_SENSOR_TIMEOUT", "2")
        return SensorClient("web-decoy-01"), collector

    yield factory
    for collector in collectors:
        collector.close()


def test_connection_reset_is_retried_once_with_same_event_and_fresh_nonce(make_client):
    client, collector = make_client(["reset", "ok"])
    assert client.emit("connection", {"source_ip": "203.0.113.9"}) is True
    assert len(collector.requests) == 2
    assert collector.requests[0]["id"] == collector.requests[1]["id"]
    assert collector.requests[0]["nonce"] != collector.requests[1]["nonce"]


def test_503_is_retried_once(make_client):
    client, collector = make_client([503, "ok"])
    assert client.emit("connection", {"source_ip": "203.0.113.9"}) is True
    assert len(collector.requests) == 2


def test_retry_that_finds_the_event_already_stored_counts_as_delivered(make_client):
    client, collector = make_client(["reset", "dup"])
    assert client.emit("connection", {"source_ip": "203.0.113.9"}) is True


def test_no_endless_retry_and_replay_cache_full_is_not_delivery(make_client):
    client, collector = make_client(["reset", "reset", "ok"])
    assert client.emit("connection", {"source_ip": "203.0.113.9"}) is False
    assert len(collector.requests) == 2  # exactly one retry

    client, collector = make_client(["reset", "replay"])
    assert client.emit("connection", {"source_ip": "203.0.113.9"}) is False


@pytest.mark.parametrize("status", [400, 401, 413, 422, 429, 500])
def test_other_statuses_are_not_retried(make_client, status):
    client, collector = make_client([status, "ok"])
    assert client.emit("connection", {"source_ip": "203.0.113.9"}) is False
    assert len(collector.requests) == 1


def test_first_attempt_duplicate_is_not_reported_as_delivered(make_client):
    # A 409 on the FIRST attempt means someone else stored this id; only a retry may treat it as ours.
    client, collector = make_client(["dup"])
    assert client.emit("connection", {"source_ip": "203.0.113.9"}) is False
    assert len(collector.requests) == 1
