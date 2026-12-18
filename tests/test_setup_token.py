"""First-access token: single use, expiry, brute-force invalidation, and the public exchange endpoint."""
from aegis_nexus import setup_token
from aegis_nexus.app import create_app


def test_token_is_single_use_expires_and_is_invalidated_by_guessing(tmp_path):
    db = tmp_path / "d.db"
    token = setup_token.create(db, now=1000.0)
    assert (tmp_path / ".setup-token.json").stat().st_mode & 0o077 == 0  # private
    assert token not in (tmp_path / ".setup-token.json").read_text()  # only the digest is stored
    assert setup_token.redeem(db, "wrong", now=1001.0) is False
    assert setup_token.redeem(db, token, now=1002.0) is True
    assert setup_token.redeem(db, token, now=1003.0) is False  # single use
    expired = setup_token.create(db, now=1000.0)
    assert setup_token.redeem(db, expired, now=1000.0 + setup_token.TTL_SECONDS + 1) is False
    fresh = setup_token.create(db, now=2000.0)
    for _ in range(setup_token.MAX_FAILURES):
        setup_token.redeem(db, "guess", now=2001.0)
    assert setup_token.redeem(db, fresh, now=2002.0) is False  # invalidated even for the right token


def test_setup_endpoint_returns_the_key_once_and_audits(tmp_path):
    app = create_app({"TESTING": False, "DATABASE_PATH": str(tmp_path / "d.db"), "BACKUP_DIR": str(tmp_path / "b"),
                      "INGEST_API_KEY": "s", "OPERATOR_API_KEY": "k" * 40, "QUARANTINE_DIR": str(tmp_path / "q"),
                      "PCAP_DIR": str(tmp_path / "p")})
    client = app.test_client()
    assert client.post("/api/v1/operator/setup", json={"token": "nope"}).status_code == 403
    token = setup_token.create(tmp_path / "d.db")
    ok = client.post("/api/v1/operator/setup", json={"token": token})
    assert ok.status_code == 200 and ok.get_json()["operator_key"] == "k" * 40
    assert "no-store" in ok.headers["Cache-Control"]
    assert client.post("/api/v1/operator/setup", json={"token": token}).status_code == 403
    audit = client.get("/api/v1/audit", headers={"X-Aegis-Operator-Key": "k" * 40}).get_json()
    assert "operator.first_access" in [i["action"] for i in audit.get("items", audit.get("entries", []))]


def test_concurrent_redemption_is_single_use_across_workers(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    db = tmp_path / "d.db"
    token = setup_token.create(db)
    barrier = Barrier(12)

    def redeem():
        barrier.wait(timeout=10)
        return setup_token.redeem(db, token)

    with ThreadPoolExecutor(max_workers=12) as executor:
        futures = [executor.submit(redeem) for _ in range(12)]
        assert sum(f.result(timeout=10) for f in futures) == 1


def test_invalid_token_input_fails_closed(tmp_path):
    db = tmp_path / "d.db"
    token = setup_token.create(db)
    assert setup_token.redeem(db, "\ud800") is False
    assert setup_token.redeem(db, token) is True


def test_independent_processes_cannot_redeem_same_token(tmp_path):
    import os
    import subprocess
    import sys
    from concurrent.futures import ThreadPoolExecutor
    from pathlib import Path

    db = tmp_path / "d.db"
    token = setup_token.create(db)
    code = ("import sys; from aegis_nexus import setup_token; "
            "print(int(setup_token.redeem(sys.argv[1], sys.argv[2])))")
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}

    def redeem(_index):
        return int(subprocess.check_output([sys.executable, "-c", code, str(db), token], env=env, timeout=10))

    with ThreadPoolExecutor(max_workers=8) as executor:
        assert sum(executor.map(redeem, range(8))) == 1
