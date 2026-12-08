"""Data & control: archive export/import, ingest stop/start and full reset (synthetic data only)."""
import hashlib
import sqlite3

import pytest

from aegis_nexus.app import create_app

OP = {"X-Aegis-Operator-Key": "o" * 40}
SENSOR = {"X-Aegis-Key": "sensor-secret"}


@pytest.fixture()
def app(tmp_path):
    return create_app({"TESTING": True, "DATABASE_PATH": str(tmp_path / "d.db"), "BACKUP_DIR": str(tmp_path / "bk"),
                       "INGEST_API_KEY": "sensor-secret", "OPERATOR_API_KEY": "o" * 40,
                       "IMPORT_MAX_BYTES": 5 * 1024 * 1024, "QUARANTINE_DIR": str(tmp_path / "q"),
                       "PCAP_DIR": str(tmp_path / "p")})


def _ingest(client, n=5):
    for i in range(n):
        r = client.post("/api/v1/events", headers=SENSOR, json={
            "honeypot": "web-01", "event_type": "connection",
            "observed": {"source_ip": f"203.0.113.{i + 1}", "service": "http", "protocol": "tcp",
                         "destination_port": 80, "source_port": 40000 + i}})
        assert r.status_code == 201, r.get_json()


def _status(client):
    return client.get("/api/v1/data/status", headers=OP).get_json()


def test_export_reset_import_roundtrip_preserves_data_chain_and_audit(app, tmp_path):
    c = app.test_client()
    _ingest(c, 5)
    exported = c.get("/api/v1/data/export", headers=OP)
    assert exported.status_code == 200
    body = exported.data
    assert exported.headers["X-Aegis-Archive-SHA256"] == hashlib.sha256(body).hexdigest()
    assert body.startswith(b"SQLite format 3\x00")
    assert "no-store" in exported.headers["Cache-Control"]

    assert c.post("/api/v1/data/reset", headers=OP, json={"confirm": "no"}).status_code == 400
    reset = c.post("/api/v1/data/reset", headers=OP, json={"confirm": "AZZERA"}).get_json()
    assert reset["reset"] is True and reset["database"]["events"] == 0 and reset["safety_backup"]
    assert _status(c)["database"]["events"] == 0
    assert app.extensions["aegis_store"].verify_event_chain()["ok"] is True
    audit = c.get("/api/v1/audit", headers=OP).get_json()
    actions = [i["action"] for i in audit.get("items", audit.get("entries", []))]
    assert "data.export" in actions and "data.reset" in actions  # the audit log survives a reset

    check = c.post("/api/v1/data/import?dry_run=1", headers={**OP, "Content-Type": "application/octet-stream"}, data=body)
    assert check.status_code == 200 and check.get_json()["report"]["events"] == 5
    assert c.post("/api/v1/data/import", headers={**OP, "Content-Type": "application/octet-stream"},
                  data=body).status_code == 400  # confirmation required
    done = c.post("/api/v1/data/import?confirm=RESTORE", headers={**OP, "Content-Type": "application/octet-stream"}, data=body)
    assert done.status_code == 200, done.get_json()
    assert done.get_json()["restored_events"] == 5 and done.get_json()["chain_ok"] is True
    assert _status(c)["database"]["events"] == 5
    assert app.extensions["aegis_store"].verify_event_chain()["ok"] is True
    _ingest(c, 1)  # the collector keeps working (and chaining) after a restore
    assert app.extensions["aegis_store"].verify_event_chain()["records_verified"] == 6
    assert (tmp_path / "bk" / "pre-restore").is_dir()


def test_import_rejects_bad_oversized_and_tampered_archives(app, tmp_path):
    c = app.test_client()
    hdr = {**OP, "Content-Type": "application/octet-stream"}
    assert c.post("/api/v1/data/import?confirm=RESTORE", headers=hdr, data=b"not a database").status_code == 422
    assert c.post("/api/v1/data/import?confirm=RESTORE", headers=hdr, data=b"").status_code == 400
    assert c.post("/api/v1/data/import?confirm=RESTORE", headers=hdr,
                  data=b"x" * (6 * 1024 * 1024)).status_code == 413
    foreign = tmp_path / "foreign.db"
    conn = sqlite3.connect(foreign)
    conn.execute("CREATE TABLE t(x)")
    conn.commit()
    conn.close()
    r = c.post("/api/v1/data/import?confirm=RESTORE", headers=hdr, data=foreign.read_bytes())
    assert r.status_code == 422 and r.get_json()["error"] == "not_an_aegis_archive"

    _ingest(c, 3)
    archive = c.get("/api/v1/data/export", headers=OP).data
    tampered = tmp_path / "tampered.db"
    tampered.write_bytes(archive)
    conn = sqlite3.connect(tampered)
    conn.execute("UPDATE events SET severity='critical' WHERE chain_seq=2")
    conn.commit()
    conn.close()
    r = c.post("/api/v1/data/import?confirm=RESTORE", headers=hdr, data=tampered.read_bytes())
    assert r.status_code == 422 and r.get_json()["error"] == "hash_chain_broken"
    assert _status(c)["database"]["events"] == 3  # nothing was replaced

    trig = tmp_path / "trig.db"
    trig.write_bytes(archive)
    conn = sqlite3.connect(trig)
    conn.execute("CREATE TRIGGER evil AFTER INSERT ON events BEGIN SELECT 1; END")
    conn.commit()
    conn.close()
    r = c.post("/api/v1/data/import?confirm=RESTORE", headers=hdr, data=trig.read_bytes())
    assert r.status_code == 422 and r.get_json()["error"] == "unexpected_triggers_or_views"


def test_stop_and_start_ingest_rejects_events_but_keeps_heartbeats(app):
    c = app.test_client()
    assert c.post("/api/v1/data/ingest", headers=OP, json={"paused": "yes"}).status_code == 400
    assert c.post("/api/v1/data/ingest", headers=OP, json={"paused": True}).get_json() == {"ingest": {"paused": True}}
    assert _status(c)["ingest"]["paused"] is True
    r = c.post("/api/v1/events", headers=SENSOR, json={
        "honeypot": "web-01", "event_type": "connection",
        "observed": {"source_ip": "203.0.113.9", "service": "http", "protocol": "tcp", "destination_port": 80}})
    assert r.status_code == 503 and r.headers["Retry-After"] == "30" and r.get_json()["error"] == "ingest_paused"
    assert _status(c)["database"]["events"] == 0
    c.post("/api/v1/data/ingest", headers=OP, json={"paused": False})
    _ingest(c, 1)
    assert _status(c)["database"]["events"] == 1


def test_reset_clears_simulation_state_and_evidence_files(app, tmp_path):
    c = app.test_client()
    _ingest(c, 2)
    c.post("/api/v1/simulation", headers=OP, json={"state": "quiet"})
    q = tmp_path / "q"
    q.mkdir(exist_ok=True)
    (q / "artifact.bin").write_bytes(b"x")
    (q / ".keep").write_bytes(b"")
    res = c.post("/api/v1/data/reset", headers=OP, json={"confirm": "RESET", "backup_first": False}).get_json()
    assert res["deleted_files"] >= 1 and not (q / "artifact.bin").exists() and (q / ".keep").exists()
    st = _status(c)
    assert st["simulation"]["events"] == 0 and st["database"]["events"] == 0 and st["database"]["alerts"] == 0
    assert st["ingest"]["paused"] is False  # a reset restores the previous ingest state


def test_export_stages_on_the_data_volume_not_in_tmp(tmp_path, monkeypatch):
    """The container /tmp is a 16 MB tmpfs: staging there made real exports fail with HTTP 500."""
    import sqlite3
    import tempfile

    from aegis_nexus import data_admin

    db = tmp_path / "data" / "aegis.db"
    db.parent.mkdir()
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE t(x)")
    conn.commit()
    conn.close()
    other_tmp = tmp_path / "tiny-tmp"
    other_tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(other_tmp))
    archive, _ = data_admin.export_archive(db)
    try:
        assert db.parent.resolve() in archive.resolve().parents
        assert not list(other_tmp.iterdir())
    finally:
        data_admin.safe_remove_tree(archive.parent)


def test_restore_failure_reports_a_diagnosable_cause(app, monkeypatch):
    from aegis_nexus import data_admin

    c = app.test_client()
    _ingest(c, 2)
    body = c.get("/api/v1/data/export", headers=OP).data

    def boom(*args, **kwargs):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(data_admin, "restore_archive", boom)
    r = c.post("/api/v1/data/import?confirm=RESTORE", headers={**OP, "Content-Type": "application/octet-stream"}, data=body)
    assert r.status_code == 500
    assert r.get_json()["error"] == "restore_failed" and "disk is full" in r.get_json()["detail"]


def test_unexpected_failure_in_dry_run_is_json_not_bare_500(app, monkeypatch):
    from aegis_nexus import data_admin

    monkeypatch.setattr(data_admin, "validate_archive", lambda path: (_ for _ in ()).throw(PermissionError("denied")))
    r = app.test_client().post("/api/v1/data/import?dry_run=1", headers={**OP, "Content-Type": "application/octet-stream"},
                               data=b"SQLite format 3\x00" + b"0" * 64)
    assert r.status_code == 500 and r.is_json and "PermissionError" in r.get_json()["detail"]


def test_restore_verification_copy_stays_off_system_tmp(app, tmp_path, monkeypatch):
    """verify_restore copied the archive into /tmp (16 MB tmpfs in the container) → ENOSPC on real databases."""
    import tempfile

    c = app.test_client()
    _ingest(c, 3)
    body = c.get("/api/v1/data/export", headers=OP).data
    tiny = tmp_path / "tiny-tmp"
    tiny.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tiny))
    r = c.post("/api/v1/data/import?confirm=RESTORE", headers={**OP, "Content-Type": "application/octet-stream"}, data=body)
    assert r.status_code == 200, r.get_json()
    assert not list(tiny.iterdir())
