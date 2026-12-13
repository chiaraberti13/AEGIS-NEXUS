"""Host-control request queue: how the console asks the *host* to expose or hide the decoys.

The console runs unprivileged in a container with no Docker socket and no firewall access (by design: a compromised
console must not mean a compromised host). To still offer "start real capture" in the UI, the console only writes a
*request* (a closed set of actions, never a command) next to the database. An optional host-side agent
(``sudo ./aegisctl control-agent install``) reads it through ``docker compose exec``, runs the existing, audited
``aegisctl live`` workflow (egress guard first, console kept private, rollback on failure) and reports back here.
Without the agent nothing can happen: the UI says so and shows how to install it.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sys
import time
from pathlib import Path
from typing import Any

ACTIONS = ("check", "enable", "disable")
AGENT_ONLINE_SECONDS = 45
STALE_RUNNING_SECONDS = 15 * 60
MAX_OUTPUT = 4000
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _dir(db_path: str | Path) -> Path:
    return Path(db_path).resolve().parent / ".control"


def _read(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def _write(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(payload, handle)
    temporary.replace(path)


def clean_output(text: str) -> str:
    text = _ANSI.sub("", text or "").replace("\r", "")
    return text[-MAX_OUTPUT:]


def agent_state(db_path: str | Path, *, now: float | None = None) -> dict[str, Any]:
    beat = _read(_dir(db_path) / "agent.json")
    current = now if now is not None else time.time()
    if not beat:
        return {"seen": False, "online": False, "age": None, "bind": None, "status_text": ""}
    age = max(0.0, current - float(beat.get("ts", 0)))
    return {"seen": True, "online": age <= AGENT_ONLINE_SECONDS, "age": int(age), "bind": beat.get("bind"),
            "status_text": str(beat.get("status_text", ""))}


def current_request(db_path: str | Path, *, now: float | None = None) -> dict[str, Any] | None:
    req = _read(_dir(db_path) / "request.json")
    if not req:
        return None
    current = now if now is not None else time.time()
    if req.get("state") == "running" and current - float(req.get("started", 0)) > STALE_RUNNING_SECONDS:
        return None
    return req


def last_result(db_path: str | Path) -> dict[str, Any] | None:
    return _read(_dir(db_path) / "result.json")


def submit(db_path: str | Path, action: str, requested_by: str, *, now: float | None = None) -> dict[str, Any] | None:
    """Queue one request; None if another one is still pending/running."""
    if action not in ACTIONS:
        raise ValueError("invalid action")
    if current_request(db_path, now=now):
        return None
    req = {"id": secrets.token_hex(8), "action": action, "state": "pending", "requested_by": str(requested_by)[:64],
           "requested": now if now is not None else time.time()}
    _write(_dir(db_path) / "request.json", req)
    return req


def claim(db_path: str | Path, *, now: float | None = None) -> dict[str, Any] | None:
    """Host agent: take the pending request (marks it running) or None."""
    path = _dir(db_path) / "request.json"
    req = _read(path)
    if not req or req.get("state") != "pending" or req.get("action") not in ACTIONS:
        return None
    req["state"] = "running"
    req["started"] = now if now is not None else time.time()
    _write(path, req)
    return {"id": req["id"], "action": req["action"]}


def finish(db_path: str | Path, request_id: str, rc: int, output: str, *, now: float | None = None) -> bool:
    path = _dir(db_path) / "request.json"
    req = _read(path)
    if not req or req.get("id") != request_id:
        return False
    _write(_dir(db_path) / "result.json", {
        "id": request_id, "action": req.get("action"), "ok": rc == 0, "rc": rc,
        "requested_by": req.get("requested_by"), "finished": now if now is not None else time.time(),
        "output": clean_output(output)})
    path.unlink(missing_ok=True)
    return True


def heartbeat(db_path: str | Path, bind: str, status_text: str, *, now: float | None = None) -> None:
    _write(_dir(db_path) / "agent.json", {"ts": now if now is not None else time.time(),
                                           "bind": str(bind)[:64], "status_text": clean_output(status_text)})


def main(argv: list[str]) -> int:
    db_path = os.getenv("AEGIS_DATABASE_PATH", "./data/aegis.db")
    if argv[:1] == ["pop"]:
        claimed = claim(db_path)
        if claimed:
            print(json.dumps(claimed))
        return 0
    if argv[:1] == ["done"] and len(argv) == 3 and argv[2].lstrip("-").isdigit():
        return 0 if finish(db_path, argv[1], int(argv[2]), sys.stdin.read()) else 1
    if argv[:1] == ["beat"] and len(argv) == 2:
        heartbeat(db_path, argv[1], sys.stdin.read())
        return 0
    print("usage: python -m aegis_nexus.control_queue pop | done ID RC | beat BIND", file=sys.stderr)
    return 64


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
