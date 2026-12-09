"""One-time first-access token: lets the installer open the console without typing the operator key.

The token is created on the host side (``aegisctl login`` / the installer run this module inside the collector
container), stored only as a SHA-256 digest next to the database, valid for 15 minutes, usable once, and
invalidated after 5 wrong attempts. It travels in the URL *fragment* (``#setup=…``), which browsers never send to
servers or proxies. Redeeming it returns the operator key to that browser, exactly as typing the key would.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sys
import time
from pathlib import Path

TTL_SECONDS = 15 * 60
MAX_FAILURES = 5


def _file(db_path: str | Path) -> Path:
    return Path(db_path).resolve().parent / ".setup-token.json"


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create(db_path: str | Path, *, now: float | None = None) -> str:
    """Create (replacing any previous) a fresh single-use token and return it."""
    token = secrets.token_urlsafe(32)
    path = _file(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"sha256": _digest(token), "expires": (now if now is not None else time.time()) + TTL_SECONDS, "failures": 0}
    temporary = path.with_suffix(".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(payload, handle)
    temporary.replace(path)
    return token


def redeem(db_path: str | Path, token: str, *, now: float | None = None) -> bool:
    """True exactly once for a valid, unexpired token; wrong guesses count towards invalidation."""
    path = _file(db_path)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    current = now if now is not None else time.time()
    if current > float(payload.get("expires", 0)):
        path.unlink(missing_ok=True)
        return False
    if hmac.compare_digest(str(payload.get("sha256", "")), _digest(str(token or ""))):
        path.unlink(missing_ok=True)
        return True
    payload["failures"] = int(payload.get("failures", 0)) + 1
    if payload["failures"] >= MAX_FAILURES:
        path.unlink(missing_ok=True)
    else:
        path.write_text(json.dumps(payload), encoding="utf-8")
    return False


def main(argv: list[str]) -> int:
    if argv[:1] != ["create"]:
        print("usage: python -m aegis_nexus.setup_token create", file=sys.stderr)
        return 64
    print(create(os.getenv("AEGIS_DATABASE_PATH", "./data/aegis.db")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
