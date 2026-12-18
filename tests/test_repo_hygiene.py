"""A fresh checkout must contain no secrets, local state or unsafe defaults."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
IN_GIT = subprocess.run(["git", "rev-parse", "--is-inside-work-tree"], cwd=ROOT, capture_output=True).returncode == 0
needs_git = pytest.mark.skipif(not IN_GIT, reason="not a git checkout (copied tree): tracked-file audit needs git")


def tracked() -> list[str]:
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [line for line in out.splitlines() if line]


@needs_git
def test_no_secret_or_state_files_are_tracked():
    bad = re.compile(r"(^|/)(\.env|\.env\.(?!example$).+|id_rsa|id_ed25519|.*\.pem|.*\.key|.*\.p12|.*\.mmdb|.*\.db|.*\.db-wal|live\.state)$")
    assert [f for f in tracked() if bad.search(f)] == []
    assert not any(f.startswith((".aegis/", "data/", "geoip/")) for f in tracked())


@needs_git
def test_no_private_key_material_or_provider_tokens_in_tracked_text():
    patterns = [
        re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----"),
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
        re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    ]
    hits = []
    for name in tracked():
        path = ROOT / name
        if not path.is_file() or path.stat().st_size > 2_000_000:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for pattern in patterns:
            # test fixtures may contain the marker text itself to exercise the redactor
            if pattern.search(text) and not name.startswith("tests/"):
                hits.append((name, pattern.pattern))
    assert hits == []


def test_env_example_ships_placeholders_and_safe_defaults():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    values = dict(re.findall(r"^([A-Z0-9_]+)=(.*)$", text, re.M))
    assert values["AEGIS_SENSOR_BIND"] == "127.0.0.1"  # no external exposure by default
    for name, value in values.items():
        if name.endswith(("_API_KEY", "_KEYS_JSON")) or name in ("AEGIS_OPERATOR_KEYS",):
            assert value == "" or value.startswith("change-me") or value == "{}", f"{name} must be a placeholder"


def test_compose_publishes_console_on_loopback_only_and_never_privileged_mode():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert '"127.0.0.1:${AEGIS_CONSOLE_PORT:-8600}:8600"' in text
    assert "privileged: true" not in text and "/var/run/docker.sock" not in text
    assert "network_mode: host" not in text


def test_docker_build_context_excludes_secrets_and_state():
    ignored = (ROOT / ".dockerignore").read_text(encoding="utf-8").split()
    for needle in (".env", ".git", ".aegis", "data", "geoip"):
        assert needle in ignored
    gitignored = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    for needle in (".env", "/.aegis/", "/data/", "/geoip/", "*.mmdb"):
        assert needle in gitignored


def test_no_active_credential_in_repo_defaults():
    # no default operator key that would work out of the box
    for name in ("docker-compose.yml", ".env.example", "install.sh"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert not re.search(r"AEGIS_OPERATOR_API_KEY[=:]\s*(admin|password|changeme|operator)\b", text, re.I), name


def test_documented_collector_settings_are_forwarded_to_compose():
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    app = (ROOT / "src/aegis_nexus/app.py").read_text(encoding="utf-8")
    collector = (ROOT / "docker-compose.yml").read_text(encoding="utf-8").split("  ssh-decoy:", 1)[0]
    overlay = (ROOT / "docker-compose.threat-context.yml").read_text(encoding="utf-8")
    documented = set(re.findall(r"^(AEGIS_[A-Z0-9_]+)=", example, re.M))
    app_settings = set(re.findall(r'os.getenv\("(AEGIS_[A-Z0-9_]+)"', app))
    # Hardened Compose must not enable the development-only unauthenticated mode.
    expected = (documented & app_settings) - {"AEGIS_ALLOW_UNAUTHENTICATED_OPERATOR"}
    mapped = set(re.findall(r"^\s+(AEGIS_[A-Z0-9_]+):", collector + "\n" + overlay, re.M))
    assert expected <= mapped
    assert "AEGIS_ALLOW_UNAUTHENTICATED_OPERATOR" not in mapped
