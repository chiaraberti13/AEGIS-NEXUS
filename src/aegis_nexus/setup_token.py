"""One-time first-access token: lets the installer open the console without typing the operator key.

The token is created on the host side (``aegisctl login`` / the installer run this module inside the collector
container), stored only as a SHA-256 digest next to the database, valid for 15 minutes, usable once, and
invalidated after 5 wrong attempts. It travels in the URL *fragment* (``#setup=…``), which browsers never send to
servers or proxies. Redeeming it returns the operator key to that browser, exactly as typing the key would.
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

TTL_SECONDS = 15 * 60
MAX_FAILURES = 5
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")


def _file(db_path: str | Path) -> Path:
    return Path(db_path).resolve().parent / ".setup-token.json"


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@contextmanager
def _locked(path: Path):
    """Use a stable lock inode across atomic replacement and removal of the token file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path.with_suffix(".lock"), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)  # also releases the process lock


def _write(path: Path, payload: dict) -> None:
    # mkstemp uses a private, unique file; an interrupted write cannot leave a
    # partially written token or replace another process's temporary file.
    fd, name = tempfile.mkstemp(prefix=".setup-token-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def create(db_path: str | Path, *, now: float | None = None) -> str:
    """Create (replacing any previous) a fresh single-use token and return it."""
    token = secrets.token_urlsafe(32)
    path = _file(db_path)
    payload = {"sha256": _digest(token), "expires": (now if now is not None else time.time()) + TTL_SECONDS, "failures": 0}
    with _locked(path):
        _write(path, payload)
    return token


def redeem(db_path: str | Path, token: str, *, now: float | None = None) -> bool:
    """True exactly once even across workers; wrong guesses invalidate atomically."""
    path = _file(db_path)
    try:
        with _locked(path):
            payload = json.loads(path.read_text(encoding="utf-8"))
            current = now if now is not None else time.time()
            if current >= float(payload["expires"]):
                path.unlink()
                return False
            if TOKEN_PATTERN.fullmatch(token) and hmac.compare_digest(payload["sha256"], _digest(token)):
                path.unlink()  # a failed unlink must not grant access
                return True
            payload["failures"] = int(payload["failures"]) + 1
            if payload["failures"] >= MAX_FAILURES:
                path.unlink()
            else:
                _write(path, payload)
    except (OSError, ValueError, TypeError, KeyError):
        return False
    return False


def main(argv: list[str]) -> int:
    if argv[:1] != ["create"]:
        print("usage: python -m aegis_nexus.setup_token create", file=sys.stderr)
        return 64
    print(create(os.getenv("AEGIS_DATABASE_PATH", "./data/aegis.db")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
