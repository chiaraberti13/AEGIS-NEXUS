"""Host agent loop with a fake `docker` and fake `aegis_live.sh`: one request is claimed, run via the allow-list and reported."""
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

from aegis_nexus import control_queue as q

ROOT = Path(__file__).resolve().parents[1]

FAKE_DOCKER = """#!/usr/bin/env bash
# `docker info` ok; `docker compose ... exec -T collector python -m aegis_nexus.control_queue ARGS` runs locally.
if [ "$1" = info ]; then exit 0; fi
args=("$@"); i=0
for a in "${args[@]}"; do i=$((i+1)); [ "$a" = collector ] && break; done
shift "$i"   # drop everything up to and including "collector"
shift 3      # python -m aegis_nexus.control_queue
exec "$AEGIS_TEST_PYTHON" -m aegis_nexus.control_queue "$@"
"""

FAKE_LIVE = """#!/usr/bin/env bash
while [ "${1:-}" = "--lang" ]; do shift 2; done
echo "fake-live $*" >> "$AEGIS_FAKE_LIVE_LOG"
echo "output for $1"
[ "$1" = status ] && echo "AEGIS_RUNTIME_BIND = 127.0.0.1"
[ "$1" = enable ] && [ -n "${AEGIS_FAKE_FAIL:-}" ] && exit 3
exit 0
"""


def _box(tmp_path):
    root = tmp_path / "repo"
    (root / "scripts").mkdir(parents=True)
    shutil.copytree(ROOT / "scripts" / "lib", root / "scripts" / "lib")
    for name in ("aegis_control_agent.sh", "aegis_env.py", "aegis_diag.py"):
        shutil.copy(ROOT / "scripts" / name, root / "scripts" / name)
    live = root / "scripts" / "aegis_live.sh"
    live.write_text(FAKE_LIVE)
    live.chmod(0o755)
    (root / "docker-compose.yml").write_text("services: {}\n")
    (root / ".env").write_text("AEGIS_SENSOR_BIND=127.0.0.1\n")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    docker = bindir / "docker"
    docker.write_text(FAKE_DOCKER)
    docker.chmod(docker.stat().st_mode | stat.S_IEXEC)
    return root, bindir


def _run_once(tmp_path, root, bindir, **extra):
    db = tmp_path / "data" / "d.db"
    env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "AEGIS_ROOT": str(root), "AEGIS_AGENT_ONCE": "1",
           "AEGIS_DATABASE_PATH": str(db), "PYTHONPATH": str(ROOT / "src"), "AEGIS_TEST_PYTHON": sys.executable,
           "AEGIS_FAKE_LIVE_LOG": str(tmp_path / "live.log"), **extra}
    return subprocess.run(["bash", str(root / "scripts" / "aegis_control_agent.sh")], env=env, capture_output=True,
                          text=True, timeout=60, check=False), db


def test_agent_runs_the_requested_action_and_reports(tmp_path):
    root, bindir = _box(tmp_path)
    db = tmp_path / "data" / "d.db"
    req = q.submit(db, "enable", "tester")
    proc, _ = _run_once(tmp_path, root, bindir)
    assert proc.returncode == 0, proc.stderr
    assert "enable --yes" in (tmp_path / "live.log").read_text()
    result = q.last_result(db)
    assert result["id"] == req["id"] and result["ok"] is True and "output for enable" in result["output"]
    assert q.agent_state(db)["online"] is True and q.agent_state(db)["bind"] == "127.0.0.1"


def test_agent_reports_failure_and_ignores_empty_queue(tmp_path):
    root, bindir = _box(tmp_path)
    db = tmp_path / "data" / "d.db"
    proc, _ = _run_once(tmp_path, root, bindir)
    log = (tmp_path / "live.log").read_text()  # only the read-only `status` refresh may run
    assert proc.returncode == 0 and "enable" not in log and "disable" not in log and "check" not in log
    q.submit(db, "enable", "tester")
    proc, _ = _run_once(tmp_path, root, bindir, AEGIS_FAKE_FAIL="1")
    assert proc.returncode == 0 and q.last_result(db)["ok"] is False and q.last_result(db)["rc"] == 3
