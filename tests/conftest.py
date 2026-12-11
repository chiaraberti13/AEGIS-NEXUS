"""Shared fixtures and an environment preflight.

The preflight turns a non-writable test environment (the classic "unable to open database file" /
SQLITE_CANTOPEN cascade: hundreds of unrelated failures from one cause) into ONE clear message, and
keeps coverage data out of a read-only checkout.
"""
import os
import sqlite3
import tempfile
from pathlib import Path

import pytest
from test_installer import box  # noqa: F401


def _sqlite_write_probe(directory: str) -> str | None:
    try:
        with tempfile.TemporaryDirectory(dir=directory) as probe:
            conn = sqlite3.connect(Path(probe) / "probe.db")
            conn.execute("CREATE TABLE t(x)")
            conn.execute("INSERT INTO t VALUES (1)")
            conn.commit()
            conn.close()
    except (OSError, sqlite3.Error) as exc:
        return f"{directory}: {exc}"
    return None


def pytest_configure(config):
    # Keep the coverage database out of a checkout the user cannot write to.
    if not os.environ.get("COVERAGE_FILE") and not os.access(os.getcwd(), os.W_OK):
        os.environ["COVERAGE_FILE"] = str(Path(tempfile.gettempdir()) / ".coverage-aegis")
    problem = _sqlite_write_probe(tempfile.gettempdir())
    if problem:
        pytest.exit(
            "ENVIRONMENT, not a product defect: SQLite cannot create a database in the temporary directory "
            f"({problem}). Set TMPDIR to a writable directory, or run ./aegisctl audit "
            "(it selects and verifies a writable work directory).",
            returncode=3,
        )


@pytest.fixture(autouse=True)
def _unsigned_ingest_for_unit_tests(monkeypatch, request):
    """Most unit tests post plain JSON to the collector; the shipped default is signed ingest.

    The product default (`AEGIS_REQUIRE_SENSOR_SIGNATURE` true) is asserted by
    `tests/test_security.py::test_signed_ingest_is_required_by_default`; every other test opts out
    here, explicitly and through the environment (never through a code path that checks for TESTING).
    """
    if request.node.get_closest_marker("signed_default"):
        monkeypatch.delenv("AEGIS_REQUIRE_SENSOR_SIGNATURE", raising=False)
    else:
        monkeypatch.setenv("AEGIS_REQUIRE_SENSOR_SIGNATURE", "false")
