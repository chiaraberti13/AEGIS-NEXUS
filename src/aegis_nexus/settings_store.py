"""Console-editable settings, stored as a small JSON file next to the database (survives restarts and updates).

Only settings that the collector can apply at runtime live here (today: the lab geolocation of private test IPs).
Secrets are never stored or returned; everything that needs a restart or touches the host stays in ``.env``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

MAX_SPEC_LENGTH = 2000


def _path(db_path: str | Path) -> Path:
    return Path(db_path).resolve().parent / "console-settings.json"


def load(db_path: str | Path) -> dict[str, Any]:
    try:
        data = json.loads(_path(db_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write(db_path: str | Path, data: dict[str, Any]) -> None:
    path = _path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(data, handle)
    temporary.replace(path)


def get(db_path: str | Path, key: str) -> Any:
    return load(db_path).get(key)


def set_value(db_path: str | Path, key: str, value: Any) -> None:
    data = load(db_path)
    data[key] = value
    _write(db_path, data)


def clear(db_path: str | Path, key: str) -> None:
    data = load(db_path)
    if data.pop(key, None) is not None:
        _write(db_path, data)
