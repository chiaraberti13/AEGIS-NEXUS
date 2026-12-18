#!/usr/bin/env python3
"""AEGIS-NEXUS `.env` toolkit: generate, validate, rotate, probe ports, redact.

Standard library only, so it runs on a bare host before anything is installed.
Used by ``install.sh`` and ``aegisctl`` and unit-tested in ``tests/test_env_tool.py``.

The set of *required* variables is derived from ``docker-compose.yml``
(``${VAR:?...}`` interpolations), so it follows the project as sensors are added
instead of being a hard-coded list. Required variables that end in ``_API_KEY``
are generated automatically; everything else keeps the value from
``.env.example``.

Commands (all accept ``--root DIR`` and ``--lang it|en``):
  init        create ``.env`` from ``.env.example`` with fresh random keys, or
              complete an existing one (only missing/placeholder/duplicate keys
              are replaced; valid values are never touched)
  validate    check ``.env``; exit 0 = ok, 1 = errors (warnings never fail)
  fix         back up .env, empty an invalid AEGIS_OPERATOR_KEYS, then run init
  describe    print the classification of every variable (required / generated /
              optional / JSON / must-stay-empty)
  show-key    print one secret (default AEGIS_OPERATOR_API_KEY) to stdout
  rotate      rotate operator or sensor keys (backs up ``.env`` first)
  ports       report host port conflicts; ``--remap`` rewrites free alternatives
  redact      stdin -> stdout filter masking every secret value of ``.env``

Secrets are never printed except by ``show-key``.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import secrets
import socket
import sys
import tempfile
import time
from pathlib import Path

PLACEHOLDER_RE = re.compile(
    r"(change-?me|replace-?me|replace-with|your[-_ ]?(key|secret)|<[^>]+>|^todo$|^xxx+$|^example$)", re.I
)
MIN_KEY_LENGTH = 32
GENERATED_BYTES = 48  # secrets.token_urlsafe(48) -> 64 chars, 384 bits

# Variables whose value must be a JSON object when set (empty means "feature off").
JSON_OBJECT_VARS = (
    "AEGIS_OPERATOR_KEYS",
    "AEGIS_SENSOR_KEYS",
    "AEGIS_SENSOR_SOURCE_CIDRS",
    "AEGIS_DECOY_PERSONA_JSON",
    "AEGIS_DETECTION_RULES_JSON",
    "AEGIS_THREAT_CONTEXT_ADAPTER_JSON",
)
# Must stay empty in a standard single-operator, single-collector installation.
MUST_BE_EMPTY_BY_DEFAULT = {
    "AEGIS_OPERATOR_KEYS": "multi-operator JSON map; the console login of a standard install is AEGIS_OPERATOR_API_KEY",
    "AEGIS_OPERATOR_API_KEY_PREVIOUS": "only set during an operator-key rotation",
    "AEGIS_INGEST_API_KEY": "legacy shared sensor key for non-Compose deployments",
}
# Optional: required only if the matching optional profile/feature is enabled.
OPTIONAL_KEYS = {
    "AEGIS_GENERIC_SENSOR_API_KEY": "generic TCP decoy profile (docker compose --profile generic)",
    "AEGIS_SURICATA_SENSOR_API_KEY": "Suricata EVE ingestion",
}
SECRET_NAME_RE = re.compile(r"_(API_KEY|SECRET|PASSWORD|TOKEN|SEED|KEYS|KEY_PREVIOUS)$")
PORT_VARS = (
    "AEGIS_CONSOLE_PORT",
    "AEGIS_PUBLIC_SSH_PORT", "AEGIS_PUBLIC_WEB_PORT", "AEGIS_PUBLIC_FTP_PORT",
    "AEGIS_PUBLIC_FTP_DATA_PORT", "AEGIS_PUBLIC_TELNET_PORT", "AEGIS_PUBLIC_SMTP_PORT",
    "AEGIS_PUBLIC_REDIS_PORT", "AEGIS_PUBLIC_MYSQL_PORT", "AEGIS_PUBLIC_SMB_PORT",
)
PORT_DEFAULTS = {
    "AEGIS_CONSOLE_PORT": 8600, "AEGIS_PUBLIC_SSH_PORT": 2222, "AEGIS_PUBLIC_WEB_PORT": 8080,
    "AEGIS_PUBLIC_FTP_PORT": 2121, "AEGIS_PUBLIC_FTP_DATA_PORT": 2122, "AEGIS_PUBLIC_TELNET_PORT": 2323,
    "AEGIS_PUBLIC_SMTP_PORT": 2525, "AEGIS_PUBLIC_REDIS_PORT": 6379, "AEGIS_PUBLIC_MYSQL_PORT": 3306,
    "AEGIS_PUBLIC_SMB_PORT": 445,
}
BOOL_VARS = (
    "AEGIS_ALLOW_UNAUTHENTICATED_OPERATOR", "AEGIS_REQUIRE_SENSOR_SIGNATURE", "AEGIS_SIGN_SENSOR_REQUESTS",
    "AEGIS_STORE_CREDENTIAL_SECRETS", "AEGIS_PCAP_ENABLED", "AEGIS_FORWARDING_ENABLED",
)
CIDR_SUFFIXES = ("_EXPOSURE_SUBNET", "_MGMT_SUBNET", "_EXPOSURE_SUBNET_V6")
OPERATOR_IDENTITY_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")

MESSAGES = {
    "seed_generated": ("Esche attivate: generato AEGIS_HONEYTOKEN_SEED (credenziale esca + file esca nei decoy).",
                       "Bait enabled: generated AEGIS_HONEYTOKEN_SEED (bait credential + bait files in the decoys)."),
    "created": ("Creato .env con {n} chiavi casuali indipendenti (permessi 600).",
                "Created .env with {n} independent random keys (mode 600)."),
    "kept": ("Chiavi valide già presenti: conservate ({n}).", "Valid keys already present: kept ({n})."),
    "generated": ("Chiave generata: {name}", "Key generated: {name}"),
    "regenerated": ("Chiave rigenerata ({why}): {name}", "Key regenerated ({why}): {name}"),
    "why_missing": ("mancante", "missing"),
    "why_placeholder": ("segnaposto", "placeholder"),
    "why_duplicate": ("duplicata", "duplicate"),
    "no_example": (".env.example non trovato in {root}", ".env.example not found in {root}"),
    "perm_warn": ("permessi di .env troppo ampi ({mode}): esegui `chmod 600 .env`",
                  ".env permissions too open ({mode}): run `chmod 600 .env`"),
    "perm_fixed": ("Permessi di .env corretti a 600.", "Fixed .env permissions to 600."),
    "ok": ("Configurazione .env valida.", "The .env configuration is valid."),
    "bad_line": ("riga {n}: formato non valido (atteso NOME=valore)", "line {n}: invalid format (expected NAME=value)"),
    "dup_var": ("{name} definita più volte (conta l'ultima occorrenza)", "{name} defined more than once (the last one wins)"),
    "missing": ("{name} è obbligatoria ma mancante o vuota", "{name} is required but missing or empty"),
    "placeholder": ("{name} contiene ancora un valore segnaposto", "{name} still holds a placeholder value"),
    "short": ("{name} è troppo corta (minimo {n} caratteri)", "{name} is too short (minimum {n} characters)"),
    "duplicate": ("{name} ha lo stesso valore di {other}: ogni chiave deve essere indipendente",
                  "{name} has the same value as {other}: every key must be independent"),
    "json_invalid": ("{name} non è JSON valido", "{name} is not valid JSON"),
    "json_object": ("{name} deve essere un oggetto JSON {{...}}", "{name} must be a JSON object {{...}}"),
    "opkeys_hint": ("Per un singolo operatore lascia AEGIS_OPERATOR_KEYS vuota: la credenziale della console è "
                    "AEGIS_OPERATOR_API_KEY. Esempio multi-operatore: {{\"alice\":\"chiave-lunga\"}}",
                    "For a single operator leave AEGIS_OPERATOR_KEYS empty: the console login is "
                    "AEGIS_OPERATOR_API_KEY. Multi-operator example: {{\"alice\":\"long-key\"}}"),
    "opkeys_identity": ("{name}: nome identità non valido (ammessi A-Z a-z 0-9 . _ @ -, max 64)",
                        "{name}: invalid identity name (allowed A-Z a-z 0-9 . _ @ -, max 64)"),
    "opkeys_value": ("{name}: ogni identità richiede una chiave (stringa) o una lista di chiavi",
                     "{name}: each identity needs a key (string) or a list of keys"),
    "opkeys_is_key": ("AEGIS_OPERATOR_KEYS contiene lo stesso valore di una chiave: sembra una chiave incollata "
                      "al posto sbagliato", "AEGIS_OPERATOR_KEYS equals one of your keys: it looks like a key pasted in the wrong field"),
    "unauth": ("AEGIS_ALLOW_UNAUTHENTICATED_OPERATOR deve essere false",
               "AEGIS_ALLOW_UNAUTHENTICATED_OPERATOR must be false"),
    "bad_bool": ("{name} deve essere true o false", "{name} must be true or false"),
    "bad_port": ("{name} non è una porta valida (1-65535)", "{name} is not a valid port (1-65535)"),
    "bad_bind": ("{name} deve essere un indirizzo IP (es. 127.0.0.1, 0.0.0.0, [::])",
                 "{name} must be an IP address (e.g. 127.0.0.1, 0.0.0.0, [::])"),
    "exposed": ("I sensori sono esposti oltre il loopback (AEGIS_SENSOR_BIND): scelta consapevole, vedi README "
                "«Esporre i sensori» e mantieni attivo l'egress guard",
                "Sensors are exposed beyond loopback (AEGIS_SENSOR_BIND): a deliberate choice, see README "
                "\"Exposing the sensors\" and keep the egress guard on"),
    "bad_cidr": ("{name} non è un CIDR valido", "{name} is not a valid CIDR"),
    "overlap": ("{name} si sovrappone a {other}", "{name} overlaps {other}"),
    "port_dup": ("{name} usa la stessa porta di {other}", "{name} uses the same port as {other}"),
    "unknown_hint": ("Variabile {name} non riconosciuta dal progetto (refuso?)",
                     "Variable {name} is not known to the project (typo?)"),
    "port_busy": ("Porta {port} ({name}) già in uso sull'host", "Port {port} ({name}) is already in use on the host"),
    "port_remap": ("{name}: {old} occupata → impostata {new}", "{name}: {old} busy → set to {new}"),
    "cleared": ("Svuotata (valore non valido): {name}", "Cleared (invalid value): {name}"),
    "rotated": ("Ruotata: {name}", "Rotated: {name}"),
    "backup": ("Backup della configurazione: {path}", "Configuration backup: {path}"),
}


class Msg:
    def __init__(self, lang: str) -> None:
        self.index = 0 if lang == "it" else 1

    def __call__(self, key: str, **kw: object) -> str:
        return MESSAGES[key][self.index].format(**kw)


# ---------------------------------------------------------------- parsing


def parse_env(text: str) -> tuple[dict[str, str], list[tuple[int, str]], list[str]]:
    """Return (values, bad_lines, duplicate_names). Mirrors docker compose's dotenv rules."""
    values: dict[str, str] = {}
    bad: list[tuple[int, str]] = []
    dups: list[str] = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", line)
        if not match:
            bad.append((number, ""))
            continue
        name, value = match.group(1), match.group(2)
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        else:
            value = re.sub(r"\s+#.*$", "", value).strip()
        if name in values:
            dups.append(name)
        values[name] = value
    return values, bad, dups


def compose_variables(root: Path) -> tuple[list[str], set[str]]:
    """(required in compose order, every referenced variable)."""
    required: list[str] = []
    seen: set[str] = set()
    for name in ("docker-compose.yml",):
        path = root / name
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r"\$\{([A-Z][A-Z0-9_]*)(:\?|:-|-|\?|\})?", text):
            seen.add(match.group(1))
            if match.group(2) in (":?", "?") and match.group(1) not in required:
                required.append(match.group(1))
    return required, seen


def is_placeholder(value: str) -> bool:
    return bool(PLACEHOLDER_RE.search(value))


def new_key() -> str:
    return secrets.token_urlsafe(GENERATED_BYTES)


def is_secret_name(name: str) -> bool:
    return bool(SECRET_NAME_RE.search(name))


def ensure_honeytoken_seed(text: str, msg: "Msg") -> str:
    """Bait (honeytoken + honeyfiles) is on by default: give the deployment its own random seed unless one is set."""
    values, _, _ = parse_env(text)
    current = values.get("AEGIS_HONEYTOKEN_SEED", "")
    if current and not is_placeholder(current):
        return text
    print(msg("seed_generated"))
    return set_var(text, "AEGIS_HONEYTOKEN_SEED", new_key())


def generated_vars(required: list[str]) -> list[str]:
    return [name for name in required if name.endswith("_API_KEY")]


def write_atomic(path: Path, text: str) -> None:
    fd, tmp = tempfile.mkstemp(prefix=".env.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.chmod(path, 0o600)


def set_var(text: str, name: str, value: str) -> str:
    """Replace NAME=... in-place (last definition), appending if absent."""
    pattern = re.compile(rf"^(\s*(?:export\s+)?{re.escape(name)}\s*=).*$", re.M)
    matches = list(pattern.finditer(text))
    if matches:
        last = matches[-1]
        return text[: last.start()] + f"{name}={value}" + text[last.end():]
    return text.rstrip("\n") + f"\n{name}={value}\n"


# ---------------------------------------------------------------- commands


def cmd_init(root: Path, lang: str, repair_perms: bool = True) -> int:
    msg = Msg(lang)
    example, env = root / ".env.example", root / ".env"
    if not example.exists():
        print(msg("no_example", root=root), file=sys.stderr)
        return 2
    required, _ = compose_variables(root)
    keys = generated_vars(required)
    if not env.exists():
        text = example.read_text(encoding="utf-8")
        for name in keys:
            text = set_var(text, name, new_key())
        text = ensure_honeytoken_seed(text, msg)
        write_atomic(env, text)
        print(msg("created", n=len(keys)))
        return 0
    if repair_perms and (env.stat().st_mode & 0o077):
        os.chmod(env, 0o600)
        print(msg("perm_fixed"))
    text = env.read_text(encoding="utf-8")
    values, _, _ = parse_env(text)
    seen: dict[str, str] = {}
    kept = 0
    for name in keys:
        value = values.get(name, "")
        why = None
        if not value:
            why = "why_missing"
        elif is_placeholder(value):
            why = "why_placeholder"
        elif value in seen:
            why = "why_duplicate"
        if why:
            fresh = new_key()
            text = set_var(text, name, fresh)
            values[name] = fresh
            print(msg("generated" if why == "why_missing" else "regenerated", name=name, why=msg(why)))
        else:
            kept += 1
        seen[values[name]] = name
    if kept:
        print(msg("kept", n=kept))
    text = ensure_honeytoken_seed(text, msg)
    if text != env.read_text(encoding="utf-8"):
        write_atomic(env, text)
    return 0


def validate(root: Path, lang: str) -> tuple[list[str], list[str]]:
    msg = Msg(lang)
    errors: list[str] = []
    warnings: list[str] = []
    env = root / ".env"
    if not env.exists():
        return [msg("missing", name=".env")], warnings
    values, bad, dups = parse_env(env.read_text(encoding="utf-8"))
    for number, _ in bad:
        errors.append(msg("bad_line", n=number))
    for name in sorted(set(dups)):
        warnings.append(msg("dup_var", name=name))
    required, referenced = compose_variables(root)
    keys = generated_vars(required)
    secret_values: dict[str, str] = {}
    for name in required:
        if not values.get(name):
            errors.append(msg("missing", name=name))
    for name in keys + [n for n in OPTIONAL_KEYS if values.get(n)]:
        value = values.get(name, "")
        if not value:
            continue
        if is_placeholder(value):
            errors.append(msg("placeholder", name=name))
        elif len(value) < MIN_KEY_LENGTH:
            errors.append(msg("short", name=name, n=MIN_KEY_LENGTH))
        if value in secret_values:
            errors.append(msg("duplicate", name=name, other=secret_values[value]))
        secret_values[value] = name
    for name in JSON_OBJECT_VARS:
        raw = values.get(name, "")
        if not raw:
            continue
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            errors.append(msg("json_invalid", name=name))
            if name == "AEGIS_OPERATOR_KEYS":
                errors.append(msg("opkeys_hint"))
                if raw in secret_values or raw == values.get("AEGIS_OPERATOR_API_KEY"):
                    errors.append(msg("opkeys_is_key"))
            continue
        if not isinstance(parsed, dict):
            errors.append(msg("json_object", name=name))
            if name == "AEGIS_OPERATOR_KEYS":
                errors.append(msg("opkeys_hint"))
            continue
        if name == "AEGIS_OPERATOR_KEYS":
            for identity, key in parsed.items():
                if not OPERATOR_IDENTITY_RE.fullmatch(str(identity)):
                    errors.append(msg("opkeys_identity", name=str(identity)[:32]))
                elif not (isinstance(key, str) or (isinstance(key, list) and all(isinstance(k, str) for k in key))):
                    errors.append(msg("opkeys_value", name=identity))
    if values.get("AEGIS_ALLOW_UNAUTHENTICATED_OPERATOR", "false").lower() == "true":
        errors.append(msg("unauth"))
    for name in BOOL_VARS:
        if values.get(name, "").lower() not in ("", "true", "false"):
            errors.append(msg("bad_bool", name=name))
    bind = values.get("AEGIS_SENSOR_BIND", "")
    if bind:
        try:
            ipaddress.ip_address(bind.strip("[]"))
        except ValueError:
            errors.append(msg("bad_bind", name="AEGIS_SENSOR_BIND"))
        else:
            if bind.strip("[]") not in ("127.0.0.1", "::1"):
                warnings.append(msg("exposed"))
    ports: dict[int, str] = {}
    for name in PORT_VARS:
        raw = values.get(name, "")
        if not raw:
            continue
        if not raw.isdigit() or not 1 <= int(raw) <= 65535:
            errors.append(msg("bad_port", name=name))
            continue
        if int(raw) in ports:
            errors.append(msg("port_dup", name=name, other=ports[int(raw)]))
        ports[int(raw)] = name
    nets: list[tuple[str, ipaddress._BaseNetwork]] = []
    for name, raw in values.items():
        if raw and (name.endswith(CIDR_SUFFIXES) or name == "AEGIS_CONSOLE_SUBNET"):
            try:
                net = ipaddress.ip_network(raw, strict=True)
            except ValueError:
                errors.append(msg("bad_cidr", name=name))
                continue
            for other_name, other in nets:
                if net.version == other.version and net.overlaps(other):
                    errors.append(msg("overlap", name=name, other=other_name))
            nets.append((name, net))
    known = referenced | set(OPTIONAL_KEYS) | set(MUST_BE_EMPTY_BY_DEFAULT) | _known_from_example(root)
    for name in values:
        if name.startswith("AEGIS_") and name not in known:
            warnings.append(msg("unknown_hint", name=name))
    mode = env.stat().st_mode & 0o777
    if mode & 0o077:
        warnings.append(msg("perm_warn", mode=oct(mode)[2:]))
    return errors, warnings


def _known_from_example(root: Path) -> set[str]:
    path = root / ".env.example"
    if not path.exists():
        return set()
    return set(re.findall(r"^#?\s*([A-Z][A-Z0-9_]+)=", path.read_text(encoding="utf-8"), re.M))


def cmd_validate(root: Path, lang: str) -> int:
    msg = Msg(lang)
    errors, warnings = validate(root, lang)
    for item in warnings:
        print("WARN  " + item)
    for item in errors:
        print("ERROR " + item)
    if not errors:
        print(msg("ok"))
    return 1 if errors else 0


def cmd_describe(root: Path, lang: str) -> int:
    it = lang == "it"
    required, _ = compose_variables(root)
    keys = generated_vars(required)
    rows = []
    for name in required:
        rows.append((name, "OBBLIGATORIA · generata automaticamente" if it and name in keys
                     else "REQUIRED · auto-generated" if name in keys else "REQUIRED"))
    for name, why in OPTIONAL_KEYS.items():
        rows.append((name, f"OPZIONALE · {why}" if it else f"OPTIONAL · {why}"))
    for name, why in MUST_BE_EMPTY_BY_DEFAULT.items():
        rows.append((name, ("VUOTA di default · " if it else "EMPTY by default · ") + why))
    for name in JSON_OBJECT_VARS:
        if name not in MUST_BE_EMPTY_BY_DEFAULT:
            rows.append((name, "JSON (oggetto) se valorizzata" if it else "JSON object when set"))
    width = max(len(name) for name, _ in rows)
    for name, kind in rows:
        print(f"{name.ljust(width)}  {kind}")
    return 0


def _load(root: Path) -> dict[str, str]:
    return parse_env((root / ".env").read_text(encoding="utf-8"))[0]


def cmd_show_key(root: Path, name: str) -> int:
    values = _load(root)
    if not values.get(name):
        return 1
    sys.stdout.write(values[name] + "\n")
    return 0


def cmd_rotate(root: Path, lang: str, targets: list[str]) -> int:
    msg = Msg(lang)
    env = root / ".env"
    text = env.read_text(encoding="utf-8")
    values, _, _ = parse_env(text)
    required, _ = compose_variables(root)
    keys = generated_vars(required)
    chosen: list[str] = []
    for target in targets or ["operator"]:
        if target == "operator":
            chosen.append("AEGIS_OPERATOR_API_KEY")
        elif target == "sensors":
            chosen.extend(n for n in keys if n != "AEGIS_OPERATOR_API_KEY")
        elif target == "all":
            chosen.extend(keys)
        elif target in keys or target in OPTIONAL_KEYS:
            chosen.append(target)
        else:
            print(f"unknown target: {target}", file=sys.stderr)
            return 2
    backup = root / f".env.bak.{time.strftime('%Y%m%d%H%M%S')}"
    write_atomic(backup, text)
    print(msg("backup", path=backup.name))
    for name in dict.fromkeys(chosen):
        if name == "AEGIS_OPERATOR_API_KEY" and values.get(name):
            # Zero-downtime cut-over: the old key stays valid until it is cleared.
            text = set_var(text, "AEGIS_OPERATOR_API_KEY_PREVIOUS", values[name])
        text = set_var(text, name, new_key())
        print(msg("rotated", name=name))
    write_atomic(env, text)
    return 0


def cmd_fix(root: Path, lang: str) -> int:
    """Repair what is safely repairable: keys (init) and an invalid AEGIS_OPERATOR_KEYS."""
    msg = Msg(lang)
    env = root / ".env"
    if not env.exists():
        return cmd_init(root, lang)
    text = env.read_text(encoding="utf-8")
    backup = root / f".env.bak.{time.strftime('%Y%m%d%H%M%S')}"
    write_atomic(backup, text)
    print(msg("backup", path=backup.name))
    values, _, _ = parse_env(text)
    raw = values.get("AEGIS_OPERATOR_KEYS", "")
    if raw:
        try:
            ok = isinstance(json.loads(raw), dict)
        except json.JSONDecodeError:
            ok = False
        if not ok:
            write_atomic(env, set_var(text, "AEGIS_OPERATOR_KEYS", ""))
            print(msg("cleared", name="AEGIS_OPERATOR_KEYS"))
    return cmd_init(root, lang)


def listening_ports() -> set[int]:
    ports: set[int] = set()
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(table).read_text(encoding="ascii").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) > 3 and fields[3] == "0A":
                ports.add(int(fields[1].rsplit(":", 1)[1], 16))
    if ports or Path("/proc/net/tcp").exists():
        return ports
    # Non-Linux fallback: connect probe on loopback for the ports we care about.
    for default in PORT_DEFAULTS.values():
        with socket.socket() as probe:
            probe.settimeout(0.2)
            if probe.connect_ex(("127.0.0.1", default)) == 0:
                ports.add(default)
    return ports


def cmd_ports(root: Path, lang: str, remap: bool, skip_running: bool) -> int:
    msg = Msg(lang)
    values = _load(root) if (root / ".env").exists() else {}
    busy = set() if skip_running else listening_ports()
    in_use = listening_ports()
    chosen = {int(values.get(n) or d) for n, d in PORT_DEFAULTS.items()}
    conflicts = 0
    text = (root / ".env").read_text(encoding="utf-8") if remap and (root / ".env").exists() else ""
    for name, default in PORT_DEFAULTS.items():
        port = int(values.get(name) or default)
        if port not in busy:
            continue
        conflicts += 1
        print(msg("port_busy", name=name, port=port))
        if remap:
            candidate = port + 10000 if port + 10000 <= 65535 else 20000 + port % 10000
            while candidate in in_use or candidate in chosen:
                candidate += 1
            text = set_var(text, name, str(candidate))
            chosen.add(candidate)
            print(msg("port_remap", name=name, old=port, new=candidate))
    if remap and conflicts:
        write_atomic(root / ".env", text)
        return 0
    return 1 if conflicts else 0


def cmd_redact(root: Path) -> int:
    secrets_found: list[str] = []
    if (root / ".env").exists():
        for name, value in _load(root).items():
            if not value or not is_secret_name(name):
                continue
            secrets_found.append(value)
            if name in {"AEGIS_OPERATOR_KEYS", "AEGIS_SENSOR_KEYS"}:
                try:
                    mapping = json.loads(value)
                except ValueError:
                    continue
                if isinstance(mapping, dict):
                    for entry in mapping.values():
                        candidates = entry if isinstance(entry, list) else [entry]
                        secrets_found.extend(key for key in candidates if isinstance(key, str) and key)
    secrets_found = sorted(set(secrets_found), key=len, reverse=True)
    for line in sys.stdin:
        for value in secrets_found:
            line = line.replace(value, "***")
        sys.stdout.write(line)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    parser.add_argument("--lang", default="en", choices=("it", "en"))
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    sub.add_parser("validate")
    sub.add_parser("describe")
    sub.add_parser("fix")
    show = sub.add_parser("show-key")
    show.add_argument("name", nargs="?", default="AEGIS_OPERATOR_API_KEY")
    rot = sub.add_parser("rotate")
    rot.add_argument("targets", nargs="*")
    prt = sub.add_parser("ports")
    prt.add_argument("--remap", action="store_true")
    prt.add_argument("--ignore-listening", action="store_true",
                     help="assume ports are held by this stack (already running)")
    sub.add_parser("redact")
    args = parser.parse_args(argv)
    root = Path(args.root)
    if args.cmd == "init":
        return cmd_init(root, args.lang)
    if args.cmd == "validate":
        return cmd_validate(root, args.lang)
    if args.cmd == "describe":
        return cmd_describe(root, args.lang)
    if args.cmd == "fix":
        return cmd_fix(root, args.lang)
    if args.cmd == "show-key":
        return cmd_show_key(root, args.name)
    if args.cmd == "rotate":
        return cmd_rotate(root, args.lang, args.targets)
    if args.cmd == "ports":
        return cmd_ports(root, args.lang, args.remap, args.ignore_listening)
    return cmd_redact(root)


if __name__ == "__main__":
    sys.exit(main())
