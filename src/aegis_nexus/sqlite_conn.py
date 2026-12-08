"""SQLite connection that is released deterministically.

The stdlib ``with sqlite3.connect(...)`` block only commits or rolls back; it never closes the connection.
Every ``with self.connect() as conn`` in the collector therefore leaked one file descriptor (plus WAL/SHM
handles) until the garbage collector ran, which exhausts RLIMIT_NOFILE under load or on low-limit hosts and
surfaces as ``unable to open database file`` / ``Too many open files``.
"""
from __future__ import annotations

import sqlite3
from typing import Any


class ClosingConnection(sqlite3.Connection):
    """Commit/rollback like the stdlib context manager, then always close."""

    def __exit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> bool:
        try:
            return bool(super().__exit__(exc_type, exc_value, traceback))
        finally:
            self.close()


def connect(path: Any, **kwargs: Any) -> ClosingConnection:
    kwargs.setdefault("timeout", 5)
    return sqlite3.connect(path, factory=ClosingConnection, **kwargs)  # type: ignore[return-value]
