"""Regression: SQLite connections must be released (EMFILE / "unable to open database file")."""
import os
import sqlite3

import pytest

from aegis_nexus.app import create_app
from aegis_nexus.sqlite_conn import ClosingConnection, connect


def _fds() -> int:
    try:
        return len(os.listdir("/proc/self/fd"))
    except OSError:
        pytest.skip("/proc/self/fd not available")


def test_with_block_closes_connection_and_still_commits(tmp_path):
    path = tmp_path / "c.db"
    with connect(path) as conn:
        conn.execute("CREATE TABLE t(x)")
        conn.execute("INSERT INTO t VALUES (1)")
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")  # closed
    with connect(path) as again:
        assert again.execute("SELECT x FROM t").fetchone()[0] == 1


def test_with_block_rolls_back_on_error_and_closes(tmp_path):
    path = tmp_path / "r.db"
    with connect(path) as conn:
        conn.execute("CREATE TABLE t(x)")
    with pytest.raises(RuntimeError):
        with connect(path) as conn:
            conn.execute("INSERT INTO t VALUES (1)")
            raise RuntimeError("boom")
    assert isinstance(conn, ClosingConnection)
    with connect(path) as again:
        assert again.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 0


def test_request_loop_does_not_grow_file_descriptors(tmp_path):
    import gc

    app = create_app({"TESTING": True, "DATABASE_PATH": str(tmp_path / "a.db"), "INGEST_API_KEY": "secret",
                      "OPERATOR_API_KEY": "op-secret-key-0123456789abcdef0123456789"})
    client = app.test_client()
    op = {"X-Aegis-Operator-Key": "op-secret-key-0123456789abcdef0123456789"}

    def one(i: int) -> None:
        client.post("/api/v1/events", headers={"X-Aegis-Key": "secret"}, json={
            "honeypot": "web-01", "event_type": "connection",
            "observed": {"source_ip": f"203.0.113.{i % 200 + 1}", "service": "http", "protocol": "tcp",
                         "destination_port": 80}})
        for url in ("/api/v1/events", "/api/v1/dashboard", "/api/v1/geo", "/api/v1/alerts"):
            client.get(url, headers=op)

    for i in range(10):  # warm-up
        one(i)
    gc.disable()  # prove release is deterministic, not left to the garbage collector
    try:
        before = _fds()
        for i in range(150):
            one(i)
        after = _fds()
    finally:
        gc.enable()
    assert after - before <= 5, f"file descriptors grew by {after - before}"


def test_concurrent_ingest_soak_keeps_chain_intact_and_fds_flat(tmp_path):
    """Controlled saturation: 8 threads x 40 ingests plus readers; no failures, flat descriptors, intact hash chain."""
    import threading

    app = create_app({"TESTING": True, "DATABASE_PATH": str(tmp_path / "soak.db"), "INGEST_API_KEY": "secret",
                      "OPERATOR_API_KEY": "op-secret-key-0123456789abcdef0123456789",
                      "INGEST_RATE_LIMIT": 100000})
    op = {"X-Aegis-Operator-Key": "op-secret-key-0123456789abcdef0123456789"}
    errors: list[str] = []
    codes: list[int] = []

    def worker(n: int) -> None:
        client = app.test_client()
        for i in range(40):
            r = client.post("/api/v1/events", headers={"X-Aegis-Key": "secret"}, json={
                "honeypot": "web-01", "event_type": "connection",
                "observed": {"source_ip": f"198.51.100.{(n * 40 + i) % 250 + 1}", "service": "http",
                             "protocol": "tcp", "destination_port": 80, "source_port": 30000 + n * 100 + i}})
            codes.append(r.status_code)
            if i % 10 == 0 and client.get("/api/v1/dashboard", headers=op).status_code >= 500:
                errors.append("dashboard 5xx")

    before = _fds()
    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    after = _fds()
    assert not errors
    assert codes.count(201) == 320, sorted(set(codes))
    assert after - before <= 10, f"file descriptors grew by {after - before}"
    result = app.extensions["aegis_store"].verify_event_chain()
    assert result["ok"] is True and not result["problems"], result
    assert result["records_verified"] == 320, result


def test_relaxed_durability_applies_only_inside_simulation_load(tmp_path):
    from aegis_nexus.sqlite_conn import RELAXED_DURABILITY

    path = tmp_path / "d.db"
    with connect(path) as normal:
        assert normal.execute("PRAGMA synchronous").fetchone()[0] == 2  # FULL, the default
    token = RELAXED_DURABILITY.set(True)
    try:
        with connect(path) as relaxed:
            assert relaxed.execute("PRAGMA synchronous").fetchone()[0] == 1  # NORMAL
    finally:
        RELAXED_DURABILITY.reset(token)
    with connect(path) as after:
        assert after.execute("PRAGMA synchronous").fetchone()[0] == 2
