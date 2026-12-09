#!/usr/bin/env python3
"""Render docs/COMANDI.md (IT) and docs/COMMANDS.md (EN) from the single command catalog used by the console.

Source of truth: src/aegis_nexus/static/commands.json (also served to the in-console "Command guide").
Run:  python3 scripts/gen_commands_doc.py          (write)       python3 scripts/gen_commands_doc.py --check   (CI/test)
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / "src/aegis_nexus/static/commands.json"
GROUPS = {
    "run": ("Avvio, stato e accesso", "Start, status and sign-in"),
    "configure": ("Credenziali e configurazione", "Credentials and configuration"),
    "test": ("Test, simulazione e demo", "Tests, simulation and demo"),
    "data": ("Dati e backup", "Data and backups"),
    "diag": ("Diagnosi e log", "Diagnostics and logs"),
    "live": ("Modalità LIVE (attacchi reali)", "LIVE mode (real attacks)"),
    "geoip": ("GeoIP, ASN e mappa", "GeoIP, ASN and map"),
    "update": ("Aggiornamenti e qualità (solo terminale)", "Updates and quality (terminal only)"),
    "install": ("Installazione", "Installation"),
    "dev": ("Sviluppo e sicurezza (Makefile)", "Development and security (Makefile)"),
}
VIEWS = {
    "dashboard": ("Dashboard", "Dashboard"), "lab": ("Test e demo", "Tests & demo"), "data": ("Dati e controllo", "Data & control"),
    "health": ("Stato", "Status"), "audit": ("Audit", "Audit"), "settings": ("Credenziali e configurazione", "Credentials & configuration"),
}
WHERE = {"ui": ("Interfaccia", "Console"), "terminal": ("Terminale", "Terminal"), "both": ("Entrambi", "Both")}
TEXT = {
    "it": ("# AEGIS-NEXUS — Elenco dei comandi", "Generato da `src/aegis_nexus/static/commands.json` (stessa fonte della pagina «Guida comandi» nella console). Non modificare a mano: `python3 scripts/gen_commands_doc.py`.\n\nI comandi da terminale si eseguono nella cartella del progetto (`cd ~/AEGIS-NEXUS`). Dove indicato «Interfaccia» la stessa operazione è nella console.",
           ("Dove", "Comando / pagina", "Cosa fa", "Quando usarlo", "Attenzione")),
    "en": ("# AEGIS-NEXUS — Command reference", "Generated from `src/aegis_nexus/static/commands.json` (same source as the in-console “Command guide”). Do not edit by hand: `python3 scripts/gen_commands_doc.py`.\n\nTerminal commands run inside the project folder (`cd ~/AEGIS-NEXUS`). Where it says “Console” the same operation is available in the web console.",
           ("Where", "Command / page", "What it does", "When to use", "Caution")),
}


def render(lang: str) -> str:
    i = 0 if lang == "it" else 1
    entries = json.loads(CATALOG.read_text(encoding="utf-8"))
    title, intro, head = TEXT[lang]
    out = [title, "", intro, ""]
    for gid, names in GROUPS.items():
        rows = [e for e in entries if e["group"] == gid]
        if not rows:
            continue
        out += [f"## {names[i]}", "", "| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
        for e in rows:
            t, d, w, warn = e[lang]
            parts = []
            if e["cmd"]:
                parts.append(f"`{e['cmd']}`")
            if e["ui"]:
                parts.append(f"{'Page' if i else 'Pagina'} «{VIEWS[e['ui']][i]}»")
            cell = "<br>".join(parts)
            out.append(f"| {WHERE[e['where']][i]} | {cell} | **{t}.** {d} | {w} | {warn} |".replace("\n", " "))
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def main() -> int:
    targets = {ROOT / "docs/COMANDI.md": render("it"), ROOT / "docs/COMMANDS.md": render("en")}
    if "--check" in sys.argv:
        stale = [str(p.relative_to(ROOT)) for p, text in targets.items() if not p.exists() or p.read_text(encoding="utf-8") != text]
        if stale:
            print("out of date (run scripts/gen_commands_doc.py): " + ", ".join(stale))
            return 1
        return 0
    for path, text in targets.items():
        path.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
