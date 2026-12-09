"""The command catalog is the single source for the console guide and docs/COMANDI.md + docs/COMMANDS.md."""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CATALOG = json.loads((ROOT / "src/aegis_nexus/static/commands.json").read_text(encoding="utf-8"))
VIEWS = {"dashboard", "lab", "data", "health", "audit", "settings"}


def test_entries_are_complete_bilingual_and_well_formed():
    ids = [e["id"] for e in CATALOG]
    assert len(ids) == len(set(ids))
    for e in CATALOG:
        assert e["where"] in {"ui", "terminal", "both"}
        assert (e["where"] == "ui") == (e["cmd"] is None), e["id"]
        assert e["where"] == "terminal" or e["ui"] in VIEWS, e["id"]
        for lang in ("it", "en"):
            title, desc, when, warn = e[lang]
            assert title.strip() and desc.strip() and when.strip(), (e["id"], lang)


def test_every_aegisctl_subcommand_and_installer_option_is_documented():
    ctl = (ROOT / "aegisctl").read_text(encoding="utf-8")
    subs = set()
    for line in re.findall(r"^  ([a-z][a-z|-]*)\)", ctl, re.M):
        subs.update(line.split("|"))
    subs -= {"up", "down", "help", "-h", "--help", "sim", "demo", "live", "geoip"}  # aliases / documented as sub-commands below
    text = " ".join(e["cmd"] or "" for e in CATALOG)
    for sub in sorted(subs | {"sim", "demo", "live", "geoip"}):
        assert f"aegisctl {sub}" in text or f"aegisctl --lang it {sub}" in text, f"aegisctl {sub} missing from the command catalog"
    installer = (ROOT / "install.sh").read_text(encoding="utf-8")
    blob = " ".join(e["it"][1] for e in CATALOG if e["id"] in {"installopts", "install"})
    for flag in re.findall(r"^    (--[a-z-]+)\)", installer, re.M):
        assert flag in blob or flag in {"--lang", "--help", "--check"} or flag.lstrip("-") in blob, flag


def test_generated_docs_are_in_sync():
    result = subprocess.run([sys.executable, str(ROOT / "scripts/gen_commands_doc.py"), "--check"], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout


def test_package_data_ships_every_static_extension():
    """The Docker image installs the package (not the checkout): every static file type must be packaged."""
    import tomllib
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    patterns = tomllib.loads((root / "pyproject.toml").read_text())["tool"]["setuptools"]["package-data"]["aegis_nexus"]
    pkg = root / "src" / "aegis_nexus"
    missing = [
        str(f.relative_to(pkg))
        for f in (pkg / "static").rglob("*")
        if f.is_file() and not any(f.relative_to(pkg).match(p) for p in patterns)
    ]
    assert not missing, f"static files not packaged: {missing}"
