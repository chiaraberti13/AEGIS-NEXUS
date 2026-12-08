#!/usr/bin/env python3
"""Stack diagnostics for install.sh / aegisctl (standard library only).

  status    stdin: `docker compose ps -a --format json`  -> table, exit 0/3
  diagnose  stdin: container logs (already redacted)     -> bilingual hints
  sensors   stdin: /api/v1/sensors/health JSON           -> per-sensor health, exit 0/3

`status` exit codes: 0 all services healthy/running, 3 at least one service is
Restarting / Exited / Unhealthy / not created. `diagnose` always exits 0 and
prints nothing when no known failure signature is found.
"""
from __future__ import annotations

import argparse
import json
import sys

EXPECTED_ALWAYS_UP_PREFIXES = ("collector", "ssh-decoy", "web-decoy", "legacy-decoy", "smtp-decoy",
                               "redis-decoy", "mysql-decoy", "smb-decoy")

# (needle in logs, hint IT, hint EN). First match of each distinct hint is printed.
SIGNATURES = [
    ("AEGIS_OPERATOR_KEYS must be valid JSON",
     "AEGIS_OPERATOR_KEYS contiene un valore non-JSON (di solito una chiave incollata per errore). Per un singolo "
     "operatore deve restare VUOTA: la credenziale della console è AEGIS_OPERATOR_API_KEY. Correggi con "
     "`./aegisctl env-fix` oppure svuota la riga in .env, poi `./aegisctl restart`.",
     "AEGIS_OPERATOR_KEYS holds a non-JSON value (usually a key pasted by mistake). For a single operator it must "
     "stay EMPTY: the console login is AEGIS_OPERATOR_API_KEY. Fix with `./aegisctl env-fix` or empty that line "
     "in .env, then `./aegisctl restart`."),
    ("AEGIS_OPERATOR_KEYS must be a JSON object", "AEGIS_OPERATOR_KEYS deve essere un oggetto JSON {\"nome\":\"chiave\"} oppure vuota.",
     "AEGIS_OPERATOR_KEYS must be a JSON object {\"name\":\"key\"} or empty."),
    ("invalid operator identity", "Nome identità operatore non valido in AEGIS_OPERATOR_KEYS (ammessi A-Z a-z 0-9 . _ @ -).",
     "Invalid operator identity name in AEGIS_OPERATOR_KEYS (allowed A-Z a-z 0-9 . _ @ -)."),
    ("Worker failed to boot", "Gunicorn non ha avviato il worker: cerca sopra la riga `ValueError`/`Error` per la causa "
     "(spesso una variabile di .env non valida). Esegui `./aegisctl env-check`.",
     "Gunicorn could not boot the worker: look above for the `ValueError`/`Error` line for the cause (often an "
     "invalid .env variable). Run `./aegisctl env-check`."),
    ("must be valid JSON", "Una variabile JSON in .env non è valida: esegui `./aegisctl env-check`.",
     "A JSON variable in .env is invalid: run `./aegisctl env-check`."),
    ("Pool overlaps", "Una subnet Docker si sovrappone a una rete esistente: cambia i valori AEGIS_*_SUBNET in .env "
     "(vedi `docker network ls`).", "A Docker subnet overlaps an existing network: change the AEGIS_*_SUBNET values "
     "in .env (see `docker network ls`)."),
    ("address already in use", "Una porta è già occupata sull'host: `./aegisctl ports --remap` assegna porte libere.",
     "A port is already in use on the host: `./aegisctl ports --remap` picks free ports."),
    ("port is already allocated", "Una porta è già occupata sull'host: `./aegisctl ports --remap` assegna porte libere.",
     "A port is already in use on the host: `./aegisctl ports --remap` picks free ports."),
    ("permission denied", "Permessi insufficienti (volume dati o socket Docker). Verifica l'appartenenza al gruppo "
     "docker o usa sudo.", "Insufficient permissions (data volume or Docker socket). Check docker group membership "
     "or use sudo."),
    ("no space left on device", "Spazio su disco esaurito: libera spazio (`docker system df`, `docker image prune`).",
     "Out of disk space: free space (`docker system df`, `docker image prune`)."),
    ("database is locked", "Database bloccato: evita copie/backup del volume a stack acceso e riavvia con `./aegisctl restart`.",
     "Database locked: avoid copying the volume while the stack runs and restart with `./aegisctl restart`."),
    ("set AEGIS_", "Manca una variabile obbligatoria in .env: esegui `./aegisctl env-fix`.",
     "A required variable is missing from .env: run `./aegisctl env-fix`."),
    ("Failed to resolve", "Risoluzione DNS fallita durante la build: verifica rete/proxy dell'host.",
     "DNS resolution failed during the build: check the host network/proxy."),
]


def _rows(raw: str) -> list[dict]:
    raw = raw.strip()
    if not raw:
        return []
    if raw.startswith("["):
        return json.loads(raw)
    return [json.loads(line) for line in raw.splitlines() if line.strip()]


def classify(row: dict) -> str:
    state = str(row.get("State", "")).lower()
    health = str(row.get("Health", "")).lower()
    if state == "restarting":
        return "restarting"
    if state in ("exited", "dead"):
        return "exited"
    if state == "created":
        return "created"
    if health == "unhealthy":
        return "unhealthy"
    if health == "starting":
        return "starting"
    if state == "running":
        return "healthy" if health == "healthy" else "running"
    return state or "unknown"


def cmd_status(lang: str, quiet: bool) -> int:
    rows = _rows(sys.stdin.read())
    it = lang == "it"
    problems = 0
    seen = set()
    for row in sorted(rows, key=lambda r: r.get("Service", "")):
        service = row.get("Service", "?")
        seen.add(service)
        kind = classify(row)
        bad = kind in ("restarting", "exited", "unhealthy", "created")
        problems += bad
        if not quiet:
            mark = "✗" if bad else ("…" if kind == "starting" else "✓")
            print(f"  {mark} {service:<14} {kind}")
    for expected in EXPECTED_ALWAYS_UP_PREFIXES:
        if expected not in seen:
            problems += 1
            print(f"  ✗ {expected:<14} " + ("non creato" if it else "not created"))
    return 3 if problems else 0


def cmd_sensors(lang: str) -> int:
    """stdin: GET /api/v1/sensors/health. One line per sensor; exit 3 when one is silent/degraded."""
    try:
        data = json.loads(sys.stdin.read() or "{}")
    except json.JSONDecodeError:
        print("  ! " + ("risposta dei sensori non leggibile" if lang == "it" else "unreadable sensor health response"))
        return 3
    sensors = data.get("sensors") or []
    if not sensors:
        print("  • " + ("nessun sensore ha ancora contattato il collector (primo heartbeat entro ~1 minuto)"
                        if lang == "it" else "no sensor has contacted the collector yet (first heartbeat within ~1 minute)"))
        return 0
    bad = 0
    for item in sensors:
        state = str(item.get("health") or item.get("state") or item.get("status") or "unknown")
        mark = "✓" if state == "healthy" else "✗"
        bad += state != "healthy"
        name = item.get("sensor_id") or item.get("id") or "?"
        recent = item.get("recent_events", 0)
        last = item.get("last_event_at") or ("nessun evento" if lang == "it" else "no events")
        beat = item.get("heartbeat_state") or "?"
        label = ("eventi 24h" if lang == "it" else "events 24h")
        print(f"  {mark} {str(name):<18} {state:<9} heartbeat={beat} {label}={recent} last={last}")
    return 3 if bad else 0


def cmd_diagnose(lang: str) -> int:
    text = sys.stdin.read()
    lowered = text.lower()
    printed = set()
    for needle, hint_it, hint_en in SIGNATURES:
        if needle.lower() in lowered:
            hint = hint_it if lang == "it" else hint_en
            if hint not in printed:
                printed.add(hint)
                print("→ " + hint)
    return 0


def cmd_sim_summary(lang: str) -> int:
    """stdin: JSON from /api/v1/simulation. Prints a one-line, labelled summary."""
    try:
        data = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        print("✗ " + ("risposta non valida" if lang == "it" else "invalid response"))
        return 1
    if "error" in data:
        print("✗ " + str(data["error"]))
        return 1
    st = data.get("status") or data
    if data.get("removed") is not None:
        print("  removed: " + ", ".join(f"{k}={v}" for k, v in sorted(data["removed"].items())))
    label = "SIMULAZIONE" if lang == "it" else "SIMULATION"
    print(f"  {label}: events={st.get('events', 0)} sessions={st.get('sessions', 0)} "
          f"alerts={st.get('alerts', 0)} cases={st.get('cases', 0)} | real_events={st.get('real_events', 0)}")
    return 0


def cmd_ips(lang: str) -> int:
    """stdin: JSON from /api/v1/events (real scope). Lists source IPs with counts and map eligibility."""
    import ipaddress

    try:
        items = (json.loads(sys.stdin.read() or "{}").get("items")) or []
    except ValueError:
        print("✗ " + ("risposta non valida" if lang == "it" else "invalid response"))
        return 1
    seen: dict[str, dict] = {}
    for event in items:
        ip = str((event.get("observed") or {}).get("source_ip") or event.get("source_ip") or "")
        if not ip:
            continue
        row = seen.setdefault(ip, {"n": 0, "last": "", "geo": False, "services": set()})
        row["n"] += 1
        row["last"] = max(row["last"], str(event.get("timestamp") or ""))
        row["geo"] = row["geo"] or bool(((event.get("enrichment") or {}).get("geo") or {}).get("data"))
        row["services"].add(str((event.get("observed") or {}).get("service") or "?"))
    if not seen:
        print("  " + ("Nessun evento reale ancora. Genera traffico: ./aegisctl test" if lang == "it"
                      else "No real events yet. Generate traffic: ./aegisctl test"))
        return 0
    head = ("IP SORGENTE", "EVENTI", "ULTIMO (UTC)", "SERVIZI", "MAPPA") if lang == "it" else (
        "SOURCE IP", "EVENTS", "LAST (UTC)", "SERVICES", "MAP")
    print(f"  {head[0]:<40} {head[1]:>6}  {head[2]:<20} {head[3]:<18} {head[4]}")
    for ip, row in sorted(seen.items(), key=lambda kv: -kv[1]["n"]):
        try:
            public = ipaddress.ip_address(ip).is_global
        except ValueError:
            public = False
        if row["geo"]:
            where = "✓ posizionato" if lang == "it" else "✓ placed"
        else:
            where = ("pubblico, senza posizione" if lang == "it" else "public, no position") if public else (
                "privato → AEGIS_LAB_GEO" if lang == "it" else "private → AEGIS_LAB_GEO")
        print(f"  {ip:<40} {row['n']:>6}  {row['last'][:19]:<20} {','.join(sorted(row['services']))[:18]:<18} {where}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--lang", default="en", choices=("it", "en"))
    sub = parser.add_subparsers(dest="cmd", required=True)
    st = sub.add_parser("status")
    st.add_argument("--quiet", action="store_true")
    sub.add_parser("diagnose")
    sub.add_parser("sensors")
    sub.add_parser("sim-summary")
    sub.add_parser("ips")
    args = parser.parse_args()
    if args.cmd == "status":
        return cmd_status(args.lang, args.quiet)
    if args.cmd == "sim-summary":
        return cmd_sim_summary(args.lang)
    if args.cmd == "ips":
        return cmd_ips(args.lang)
    return cmd_sensors(args.lang) if args.cmd == "sensors" else cmd_diagnose(args.lang)


if __name__ == "__main__":
    sys.exit(main())
