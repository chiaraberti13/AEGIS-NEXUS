"""Honeyfiles: bait files planted in the decoys. Reading one is, by design, an unauthorised act.

Like the honeytoken credential they are opt-in per deployment (``AEGIS_HONEYTOKEN_SEED``): without a seed no file is
planted and the collector never raises ``honeyfile_access``. The *content* is synthetic and derived from the seed
(never a real secret); it embeds the honeytoken credential, so using what was read raises ``honeytoken_reuse`` too.

Matching is deliberately literal and best-effort (a command that mentions the bait path, an HTTP request for the bait
URL): it records that a bait file was *reached*, not who the actor is.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

from .honeytokens import honeytoken_credential

# Paths relative to the decoy user's home (SSH shell). The collector matches these without knowing the persona user.
SSH_RELATIVE_PATHS = (".backup-service.env", ".aws/credentials", "passwords.txt")
# Request paths on the web decoy (query strings are not part of ``observed.path``).
WEB_PATHS = ("/.env", "/backup/backup.sql")

SIMULATION_FILE_ID = "hf_simulation"


def _digest(label: str) -> str:
    token = honeytoken_credential()
    seed = token.token_id if token else "none"
    return hashlib.sha256(f"aegis-honeyfile-v1:{seed}:{label}".encode()).hexdigest()


def honeyfiles_enabled() -> bool:
    return honeytoken_credential() is not None


def _aws_pair() -> tuple[str, str]:
    key = "AKIA" + _digest("aws-id")[:16].upper()  # looks like an access key id; not a valid AWS identity
    secret = _digest("aws-secret")[:40]
    return key, secret


def ssh_honeyfiles(username: str) -> dict[str, str]:
    """Absolute path -> content planted in the SSH fake filesystem (empty when honeytokens are disabled)."""
    token = honeytoken_credential()
    if token is None:
        return {}
    home = f"/home/{username}"
    key, secret = _aws_pair()
    return {
        f"{home}/.backup-service.env": f"BACKUP_USER={token.username}\nBACKUP_PASSWORD={token.password}\n",
        f"{home}/.aws/credentials": f"[default]\naws_access_key_id = {key}\naws_secret_access_key = {secret}\n",
        f"{home}/passwords.txt": f"nas-backup  {token.username}  {token.password}\n",
    }


def web_honeyfiles() -> dict[str, str]:
    """Request path -> body served by the web decoy (empty when honeytokens are disabled)."""
    token = honeytoken_credential()
    if token is None:
        return {}
    return {
        "/.env": (
            "APP_ENV=production\nDB_HOST=10.0.4.12\nDB_NAME=archive\n"
            f"DB_USER={token.username}\nDB_PASSWORD={token.password}\n"
        ),
        "/backup/backup.sql": (
            "-- Archive dump (restore with the backup service account)\n"
            f"-- account: {token.username} / {token.password}\n"
            "CREATE TABLE documents (id INT PRIMARY KEY, title VARCHAR(128));\n"
        ),
    }


def _file_id(label: str) -> str:
    return "hf_" + _digest("id:" + label)[:12]


def _ssh_pattern(relative: str) -> re.Pattern[str]:
    return re.compile(r"(?:^|[\s/~'\"=])" + re.escape(relative) + r"(?:$|[\s'\";|&<>])")


_SSH_PATTERNS = tuple((rel, _ssh_pattern(rel)) for rel in SSH_RELATIVE_PATHS)


def match_honeyfile(event: dict[str, Any], *, simulation: bool = False) -> dict[str, str] | None:
    """Return ``{"file_id", "channel", "path"}`` when the event reached a bait file, else None.

    Real events are matched only when honeyfiles are enabled; simulation events use a fixed public fixture id so the
    rule can be demonstrated without an operator secret.
    """
    if not simulation and not honeyfiles_enabled():
        return None
    observed = event.get("observed")
    if not isinstance(observed, dict):
        return None
    ident = (lambda label: SIMULATION_FILE_ID) if simulation else _file_id
    event_type = str(event.get("event_type") or "")
    if event_type == "command":
        command = observed.get("command")
        if isinstance(command, str):
            lowered = command.lower()
            for relative, pattern in _SSH_PATTERNS:
                if pattern.search(lowered):
                    return {"file_id": ident(relative), "channel": "ssh", "path": relative}
        return None
    if event_type.startswith("web."):
        path = observed.get("path")
        if isinstance(path, str) and path.lower() in WEB_PATHS:
            return {"file_id": ident(path.lower()), "channel": "web", "path": path.lower()}
    return None
