"""Console → host-agent request queue: closed action set, single slot, heartbeat, CLI used by the agent."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from aegis_nexus import control_queue as q

ROOT = Path(__file__).resolve().parents[1]


def test_submit_claim_finish_roundtrip(tmp_path):
    db = tmp_path / "d.db"
    req = q.submit(db, "enable", "alice", now=100)
    assert req and q.current_request(db, now=101)["state"] == "pending"
    assert q.submit(db, "disable", "bob", now=101) is None  # single slot: busy
    claimed = q.claim(db, now=102)
    assert claimed == {"id": req["id"], "action": "enable"}
    assert q.claim(db, now=103) is None  # already running
    assert q.finish(db, "wrong-id", 0, "x") is False
    assert q.finish(db, req["id"], 1, "\x1b[31mboom\x1b[0m\r\nline", now=110) is True
    result = q.last_result(db)
    assert result["ok"] is False and result["rc"] == 1 and result["output"] == "boom\nline"
    assert q.current_request(db) is None and q.submit(db, "check", "alice") is not None


def test_only_the_fixed_actions_are_accepted(tmp_path):
    for bad in ("rm -rf /", "enable --ssh-22", "", "ENABLE"):
        with pytest.raises(ValueError):
            q.submit(tmp_path / "d.db", bad, "x")


def test_stale_running_request_does_not_block_forever(tmp_path):
    db = tmp_path / "d.db"
    q.submit(db, "enable", "a", now=0)
    q.claim(db, now=1)
    assert q.current_request(db, now=1 + q.STALE_RUNNING_SECONDS + 1) is None


def test_heartbeat_online_then_offline_and_output_is_bounded(tmp_path):
    db = tmp_path / "d.db"
    assert q.agent_state(db) == {"seen": False, "online": False, "age": None, "bind": None, "status_text": ""}
    q.heartbeat(db, "0.0.0.0", "x" * 10000, now=1000)
    online = q.agent_state(db, now=1010)
    assert online["online"] and online["bind"] == "0.0.0.0" and len(online["status_text"]) == q.MAX_OUTPUT
    assert q.agent_state(db, now=1000 + q.AGENT_ONLINE_SECONDS + 5)["online"] is False


def test_cli_used_by_the_agent(tmp_path):
    db = tmp_path / "d.db"
    env = {**os.environ, "AEGIS_DATABASE_PATH": str(db), "PYTHONPATH": str(ROOT / "src")}

    def run(*args, stdin=""):
        return subprocess.run([sys.executable, "-m", "aegis_nexus.control_queue", *args], input=stdin, text=True,
                              capture_output=True, env=env, check=False)

    assert run("pop").stdout == ""  # nothing pending
    req = q.submit(db, "disable", "cli-test")
    popped = json.loads(run("pop").stdout)
    assert popped == {"id": req["id"], "action": "disable"}
    assert run("done", req["id"], "0", stdin="ok\n").returncode == 0
    assert q.last_result(db)["ok"] is True
    assert run("beat", "127.0.0.1", stdin="status").returncode == 0 and q.agent_state(db)["bind"] == "127.0.0.1"
    assert run("bogus").returncode == 64
