"""Lab API: the UI's local real test talks only to the configured decoy target."""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from aegis_nexus.app import create_app

OP = {"X-Aegis-Operator-Key": "o" * 40}


class _Decoy(BaseHTTPRequestHandler):
    seen: list[tuple[str, str]] = []

    def do_GET(self):  # noqa: N802
        _Decoy.seen.append((self.path, self.headers.get("User-Agent", "")))
        self.send_response(404 if self.path == "/backup.zip" else 200)
        self.end_headers()
        self.wfile.write(b"x")

    def log_message(self, *args):
        pass


@pytest.fixture()
def decoy():
    _Decoy.seen = []
    server = HTTPServer(("127.0.0.1", 0), _Decoy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def _app(tmp_path, url):
    return create_app({"TESTING": True, "DATABASE_PATH": str(tmp_path / "d.db"), "BACKUP_DIR": str(tmp_path / "b"),
                       "INGEST_API_KEY": "s", "OPERATOR_API_KEY": "o" * 40, "LAB_TEST_URL": url,
                       "QUARANTINE_DIR": str(tmp_path / "q"), "PCAP_DIR": str(tmp_path / "p")})


def test_local_test_sends_the_probe_paths_to_the_configured_decoy(tmp_path, decoy):
    client = _app(tmp_path, decoy).test_client()
    assert client.post("/api/v1/lab/test").status_code in {401, 403}  # operator only
    r = client.post("/api/v1/lab/test", headers=OP)
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body["sent"] == 8 and body["answered"] == 8
    assert [p for p, _ in _Decoy.seen][:3] == ["/admin", "/wp-login.php", "/.env"]
    assert {ua for _, ua in _Decoy.seen} == {"aegis-selftest-ui"}
    # a second call inside the minimum interval is refused
    assert client.post("/api/v1/lab/test", headers=OP).status_code == 429


def test_local_test_reports_unreachable_and_unconfigured(tmp_path):
    assert _app(tmp_path, "").test_client().post("/api/v1/lab/test", headers=OP).status_code == 409
    r = _app(tmp_path, "http://127.0.0.1:9").test_client().post("/api/v1/lab/test", headers=OP)
    assert r.status_code == 502 and r.get_json()["error"] == "decoy_unreachable"
