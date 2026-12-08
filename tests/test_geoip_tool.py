"""Tests of scripts/aegis_geoip.sh (aegisctl geoip) with local files and a local HTTP server.

Not covered: the real download.db-ip.com endpoint (network policy of the build
environment) and loading the databases in a real collector container.
"""
from __future__ import annotations

import datetime
import gzip
import os
import subprocess
import threading
from functools import partial
from http.server import HTTPServer, SimpleHTTPRequestHandler

import pytest

from test_installer import seed_env

BLOB = os.urandom(150_000)  # > 100 kB, as the script requires


def geoip(box, *args, env_extra=None):
    env = {"PATH": str(box["bin"]), "HOME": str(box["tmp"]), "NO_COLOR": "1", "LANG": "C", "AEGIS_ROOT": str(box["repo"])}
    env.update(env_extra or {})
    return subprocess.run(["bash", str(box["repo"] / "scripts" / "aegis_geoip.sh"), *args], cwd=box["repo"], env=env,
                          capture_output=True, text=True, timeout=60, input="")


@pytest.fixture()
def ready(request):
    box = request.getfixturevalue("box")  # fixture defined in tests/test_installer.py
    seed_env(box, 18600)
    (box["bin"] / "docker").unlink()  # apply() then only warns instead of recreating a container
    return box


def env_text(box):
    return (box["repo"] / ".env").read_text()


def test_status_reports_disabled_without_files(ready):
    result = geoip(ready, "status")
    assert result.returncode == 0
    assert "absent" in result.stdout or "assente" in result.stdout
    assert "Overlay not enabled" in result.stdout or "Overlay non attivo" in result.stdout


def test_use_copies_databases_and_enables_overlay_idempotently(ready, tmp_path):
    city, asn = tmp_path / "dbip-city.mmdb", tmp_path / "my-ASN.mmdb"
    city.write_bytes(BLOB)
    asn.write_bytes(BLOB)
    for _ in range(2):
        result = geoip(ready, "use", str(city), str(asn))
        assert result.returncode == 0, result.stdout + result.stderr
    geo = ready["repo"] / "geoip"
    assert (geo / "GeoLite2-City.mmdb").read_bytes() == BLOB and (geo / "GeoLite2-ASN.mmdb").read_bytes() == BLOB
    text = env_text(ready)
    assert text.count("docker-compose.geoip.yml") == 1 and "AEGIS_GEOIP_DIR=./geoip" in text
    assert oct((ready["repo"] / ".env").stat().st_mode & 0o777) == "0o600"
    assert "Overlay enabled" in geoip(ready, "status").stdout


def test_use_rejects_missing_file_and_unrecognised_name(ready, tmp_path):
    assert geoip(ready, "use", str(tmp_path / "nope.mmdb")).returncode != 0
    odd = tmp_path / "random.mmdb"
    odd.write_bytes(BLOB)
    result = geoip(ready, "use", str(odd))
    assert result.returncode != 0 and "City" in result.stdout + result.stderr
    assert "docker-compose.geoip.yml" not in env_text(ready)


def _serve(directory):
    handler = partial(SimpleHTTPRequestHandler, directory=str(directory))
    handler.log_message = lambda *a, **k: None
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _publish(directory, month, kinds=("city", "asn"), payload=BLOB):
    for kind in kinds:
        (directory / f"dbip-{kind}-lite-{month}.mmdb.gz").write_bytes(gzip.compress(payload))


def test_install_dbip_downloads_from_local_server_with_previous_month_fallback(ready, tmp_path):
    first = datetime.date.today().replace(day=1)
    previous = (first - datetime.timedelta(days=1)).strftime("%Y-%m")
    web = tmp_path / "web"
    web.mkdir()
    _publish(web, previous)  # current month not yet published
    server = _serve(web)
    try:
        result = geoip(ready, "install-dbip", "--accept-license",
                       env_extra={"AEGIS_GEOIP_DBIP_BASE_URL": f"http://127.0.0.1:{server.server_port}"})
    finally:
        server.shutdown()
    assert result.returncode == 0, result.stdout + result.stderr
    geo = ready["repo"] / "geoip"
    assert (geo / "GeoLite2-City.mmdb").read_bytes() == BLOB
    assert "DB-IP" in (geo / "ATTRIBUTION.txt").read_text()
    assert "docker-compose.geoip.yml" in env_text(ready)


def test_install_dbip_refuses_without_licence_acceptance(ready):
    result = geoip(ready, "install-dbip")  # stdin empty -> default "no"
    assert result.returncode != 0
    assert not (ready["repo"] / "geoip" / "GeoLite2-City.mmdb").exists()


def test_install_dbip_rejects_corrupt_or_tiny_download_and_keeps_existing(ready, tmp_path):
    geo = ready["repo"] / "geoip"
    geo.mkdir()
    (geo / "GeoLite2-City.mmdb").write_bytes(b"old")
    web = tmp_path / "web"
    web.mkdir()
    month = datetime.date.today().strftime("%Y-%m")
    _publish(web, month, payload=b"tiny")
    server = _serve(web)
    try:
        result = geoip(ready, "install-dbip", "--accept-license",
                       env_extra={"AEGIS_GEOIP_DBIP_BASE_URL": f"http://127.0.0.1:{server.server_port}"})
    finally:
        server.shutdown()
    assert result.returncode != 0
    assert (geo / "GeoLite2-City.mmdb").read_bytes() == b"old"
    assert "docker-compose.geoip.yml" not in env_text(ready)


def test_install_dbip_reports_unreachable_server(ready):
    result = geoip(ready, "install-dbip", "--accept-license", env_extra={"AEGIS_GEOIP_DBIP_BASE_URL": "http://127.0.0.1:9"})
    assert result.returncode != 0 and "geoip use" in result.stdout + result.stderr
