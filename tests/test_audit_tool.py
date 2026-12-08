"""The permanent audit tool must run isolated, classify outcomes honestly and never touch operator data."""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import aegis_audit  # noqa: E402


def test_pick_workdir_skips_unwritable_candidates(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")  # a file where a directory is needed -> mkdir fails
    good, attempts = aegis_audit.pick_workdir(str(blocker / "sub"))
    assert good is not None and attempts and "sub" in attempts[0]


def test_audit_runs_isolated_and_reports_real_outcomes(tmp_path):
    sentinel = tmp_path / "operational.db"
    sentinel.write_text("do-not-touch")
    env = {**os.environ, "AEGIS_DATABASE_PATH": str(sentinel)}
    report = tmp_path / "rep"
    proc = subprocess.run(
        [sys.executable, "scripts/aegis_audit.py", "--skip-tests", "--skip-browser", "--workdir", str(tmp_path / "w"),
         "--report", str(report)], cwd=ROOT, env=env, capture_output=True, text=True, timeout=180)
    assert proc.returncode in (0, 1), proc.stderr
    assert sentinel.read_text() == "do-not-touch"
    data = json.loads(report.with_suffix(".json").read_text())
    statuses = {c["status"] for c in data["checks"]}
    assert statuses <= set(aegis_audit.STATUSES)
    by_id = {c["id"]: c["status"] for c in data["checks"]}
    assert "SIM-01" in by_id, [(c["id"], c["status"], c["detail"][:200]) for c in data["checks"] if c["status"] != "PASS"]
    for must in ("SIM-01", "SIM-04", "SEP-01", "SEP-02", "SEP-03"):
        assert by_id[must] == "PASS", (must, by_id[must])
    assert by_id["UI-00"] == "SKIPPED" and by_id["TST-01"] == "SKIPPED"  # skipped is never reported as PASS
    assert data["matrix"] and "| Feature" in report.with_suffix(".md").read_text()


def test_environment_probe_reports_unwritable_directory_once(tmp_path):
    import conftest
    assert conftest._sqlite_write_probe(str(tmp_path)) is None
    assert "nonexistent" in (conftest._sqlite_write_probe(str(tmp_path / "nonexistent")) or "")
