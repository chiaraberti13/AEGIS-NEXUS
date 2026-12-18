"""Regression tests for scripts/aegis_env.py (installer `.env` toolkit).

These reproduce the problems of the real Ubuntu 25.10 installation: manual key
generation, placeholders left in .env, and a mis-set AEGIS_OPERATOR_KEYS that
stopped the collector with "AEGIS_OPERATOR_KEYS must be valid JSON".
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "scripts" / "aegis_env.py"

spec = importlib.util.spec_from_file_location("aegis_env", TOOL)
env_tool = importlib.util.module_from_spec(spec)
sys.modules["aegis_env"] = env_tool
spec.loader.exec_module(env_tool)


@pytest.fixture()
def root(tmp_path):
    shutil.copy(ROOT / "docker-compose.yml", tmp_path)
    shutil.copy(ROOT / ".env.example", tmp_path)
    return tmp_path


def run(root, *args, lang="en"):
    return subprocess.run(
        [sys.executable, str(TOOL), "--root", str(root), "--lang", lang, *args],
        capture_output=True, text=True,
    )


def values(root):
    return env_tool.parse_env((root / ".env").read_text())[0]


def required_keys(root):
    required, _ = env_tool.compose_variables(root)
    return env_tool.generated_vars(required)


def test_required_variables_are_derived_from_compose(root):
    required, referenced = env_tool.compose_variables(root)
    assert set(required) >= {
        "AEGIS_SSH_SENSOR_API_KEY", "AEGIS_WEB_SENSOR_API_KEY", "AEGIS_LEGACY_SENSOR_API_KEY",
        "AEGIS_SMTP_SENSOR_API_KEY", "AEGIS_REDIS_SENSOR_API_KEY", "AEGIS_MYSQL_SENSOR_API_KEY",
        "AEGIS_SMB_SENSOR_API_KEY", "AEGIS_OPERATOR_API_KEY",
    }
    assert "AEGIS_GENERIC_SENSOR_API_KEY" not in required  # optional profile
    # A new sensor added to the compose file is picked up without touching the tool.
    compose = (root / "docker-compose.yml").read_text()
    (root / "docker-compose.yml").write_text(compose + "\n# ${AEGIS_NEWSENSOR_SENSOR_API_KEY:?set it}\n")
    assert "AEGIS_NEWSENSOR_SENSOR_API_KEY" in env_tool.generated_vars(env_tool.compose_variables(root)[0])


def test_init_creates_private_env_with_independent_strong_keys(root):
    result = run(root, "init")
    assert result.returncode == 0, result.stderr
    env = root / ".env"
    assert stat.S_IMODE(env.stat().st_mode) == 0o600
    vals = values(root)
    keys = required_keys(root)
    assert len(keys) == 8
    generated = [vals[k] for k in keys]
    assert len(set(generated)) == 8, "keys must be independent"
    assert all(len(v) >= 64 and not env_tool.is_placeholder(v) for v in generated)
    assert vals["AEGIS_OPERATOR_KEYS"] == ""  # standard install: single operator
    assert vals["AEGIS_OPERATOR_API_KEY_PREVIOUS"] == ""
    assert vals["AEGIS_ALLOW_UNAUTHENTICATED_OPERATOR"] == "false"
    assert run(root, "validate").returncode == 0
    for secret in generated:
        assert secret not in result.stdout + result.stderr  # never echoed


def test_init_is_idempotent_and_preserves_valid_config(root):
    run(root, "init")
    text = (root / ".env").read_text()
    text = text.replace("AEGIS_RETENTION_DAYS=30", "AEGIS_RETENTION_DAYS=90")
    (root / ".env").write_text(text)
    before = (root / ".env").read_text()
    again = run(root, "init")
    assert again.returncode == 0
    assert (root / ".env").read_text() == before  # custom value and all keys untouched


def test_missing_placeholder_and_duplicate_keys_are_regenerated_only(root):
    run(root, "init")
    vals = values(root)
    keep = vals["AEGIS_SSH_SENSOR_API_KEY"]
    text = (root / ".env").read_text()
    text = re.sub(r"^AEGIS_WEB_SENSOR_API_KEY=.*$", "AEGIS_WEB_SENSOR_API_KEY=", text, flags=re.M)
    text = re.sub(r"^AEGIS_SMTP_SENSOR_API_KEY=.*$", "AEGIS_SMTP_SENSOR_API_KEY=change-me-smtp-with-a-different-long-random-secret", text, flags=re.M)
    text = re.sub(r"^AEGIS_REDIS_SENSOR_API_KEY=.*$", f"AEGIS_REDIS_SENSOR_API_KEY={keep}", text, flags=re.M)
    (root / ".env").write_text(text)
    assert run(root, "validate").returncode == 1
    assert run(root, "init").returncode == 0
    after = values(root)
    assert after["AEGIS_SSH_SENSOR_API_KEY"] == keep  # valid key preserved
    assert len({after[k] for k in required_keys(root)}) == 8
    assert run(root, "validate").returncode == 0


def test_example_placeholders_are_rejected(root):
    shutil.copy(root / ".env.example", root / ".env")
    result = run(root, "validate")
    assert result.returncode == 1
    assert "placeholder" in result.stdout


def test_short_key_is_an_error_not_silently_replaced(root):
    run(root, "init")
    text = re.sub(r"^AEGIS_OPERATOR_API_KEY=.*$", "AEGIS_OPERATOR_API_KEY=short", (root / ".env").read_text(), flags=re.M)
    (root / ".env").write_text(text)
    assert "too short" in run(root, "validate").stdout
    run(root, "init")
    assert values(root)["AEGIS_OPERATOR_API_KEY"] == "short"  # explicit rotation is required


@pytest.mark.parametrize("bad", ["not-json-at-all", "abcDEF123_pasted_console_key", "[1,2]", "{unclosed", '"string"'])
def test_invalid_operator_keys_are_caught_before_start(root, bad):
    """Real-install regression: ValueError: AEGIS_OPERATOR_KEYS must be valid JSON."""
    run(root, "init")
    text = re.sub(r"^AEGIS_OPERATOR_KEYS=.*$", f"AEGIS_OPERATOR_KEYS={bad}", (root / ".env").read_text(), flags=re.M)
    (root / ".env").write_text(text)
    result = run(root, "validate", lang="it")
    assert result.returncode == 1
    assert "AEGIS_OPERATOR_KEYS" in result.stdout
    assert "lascia AEGIS_OPERATOR_KEYS vuota" in result.stdout
    # The application itself refuses the same value, so the validator mirrors the real failure.
    from aegis_nexus.app import _load_operator_keys

    with pytest.raises(ValueError, match="AEGIS_OPERATOR_KEYS"):
        _load_operator_keys(bad)


def test_pasted_operator_key_is_called_out(root):
    run(root, "init")
    key = values(root)["AEGIS_OPERATOR_API_KEY"]
    text = re.sub(r"^AEGIS_OPERATOR_KEYS=.*$", f"AEGIS_OPERATOR_KEYS={key}", (root / ".env").read_text(), flags=re.M)
    (root / ".env").write_text(text)
    out = run(root, "validate").stdout
    assert "pasted in the wrong field" in out
    assert key not in out


def test_validator_agrees_with_application_loader(root):
    from aegis_nexus.app import _load_operator_keys

    run(root, "init")
    samples = ['{"alice":"a-long-secret-value-0123456789abcdef"}', '{"bob":["k1-long-secret-0123456789abcdef","k2"]}',
               "{}", '{"bad name!":"x"}', '{"x":5}']
    for sample in samples:
        text = re.sub(r"^AEGIS_OPERATOR_KEYS=.*$", f"AEGIS_OPERATOR_KEYS={sample}", (root / ".env").read_text(), flags=re.M)
        (root / ".env").write_text(text)
        try:
            _load_operator_keys(sample)
            app_ok = True
        except ValueError:
            app_ok = False
        assert (run(root, "validate").returncode == 0) == app_ok, sample


def test_fix_empties_invalid_operator_keys_with_backup(root):
    run(root, "init")
    text = re.sub(r"^AEGIS_OPERATOR_KEYS=.*$", "AEGIS_OPERATOR_KEYS=oops", (root / ".env").read_text(), flags=re.M)
    (root / ".env").write_text(text)
    key = values(root)["AEGIS_OPERATOR_API_KEY"]
    assert run(root, "fix").returncode == 0
    assert run(root, "validate").returncode == 0
    assert values(root)["AEGIS_OPERATOR_API_KEY"] == key  # credentials untouched
    backups = list(root.glob(".env.bak.*"))
    assert len(backups) == 1 and stat.S_IMODE(backups[0].stat().st_mode) == 0o600


def test_unsafe_and_malformed_settings_are_rejected(root):
    run(root, "init")
    extra = "\nAEGIS_ALLOW_UNAUTHENTICATED_OPERATOR=true\nAEGIS_PUBLIC_WEB_PORT=99999\nAEGIS_SENSOR_BIND=lan\n"
    text = (root / ".env").read_text().replace("AEGIS_ALLOW_UNAUTHENTICATED_OPERATOR=false\n", "") + extra
    text = text.replace("AEGIS_SSH_EXPOSURE_SUBNET=172.30.101.0/24", "AEGIS_SSH_EXPOSURE_SUBNET=172.30.102.0/24")
    (root / ".env").write_text(text + "this line is garbage\n")
    out = run(root, "validate").stdout
    for needle in ("must be false", "not a valid port", "must be an IP address", "overlaps", "invalid format"):
        assert needle in out, needle


def test_exposed_sensor_bind_is_a_warning_not_an_error(root):
    run(root, "init")
    text = re.sub(r"^AEGIS_SENSOR_BIND=.*$", "AEGIS_SENSOR_BIND=0.0.0.0", (root / ".env").read_text(), flags=re.M)
    (root / ".env").write_text(text)
    result = run(root, "validate")
    assert result.returncode == 0 and "WARN" in result.stdout


def test_loose_permissions_warn_and_init_repairs(root):
    run(root, "init")
    os.chmod(root / ".env", 0o644)
    assert "permissions" in run(root, "validate").stdout
    run(root, "init")
    assert stat.S_IMODE((root / ".env").stat().st_mode) == 0o600


def test_rotate_operator_keeps_previous_for_zero_downtime(root):
    run(root, "init")
    old = values(root)["AEGIS_OPERATOR_API_KEY"]
    sensor = values(root)["AEGIS_SSH_SENSOR_API_KEY"]
    result = run(root, "rotate", "operator")
    assert result.returncode == 0
    new = values(root)
    assert new["AEGIS_OPERATOR_API_KEY"] != old and new["AEGIS_OPERATOR_API_KEY_PREVIOUS"] == old
    assert new["AEGIS_SSH_SENSOR_API_KEY"] == sensor
    assert old not in result.stdout and new["AEGIS_OPERATOR_API_KEY"] not in result.stdout
    assert list(root.glob(".env.bak.*"))
    assert run(root, "validate").returncode == 0


def test_rotate_sensors_changes_only_sensor_keys(root):
    run(root, "init")
    before = values(root)
    assert run(root, "rotate", "sensors").returncode == 0
    after = values(root)
    assert after["AEGIS_OPERATOR_API_KEY"] == before["AEGIS_OPERATOR_API_KEY"]
    assert all(after[k] != before[k] for k in required_keys(root) if k != "AEGIS_OPERATOR_API_KEY")


def test_show_key_prints_only_the_requested_secret(root):
    run(root, "init")
    result = run(root, "show-key")
    assert result.stdout.strip() == values(root)["AEGIS_OPERATOR_API_KEY"]
    assert run(root, "show-key", "AEGIS_DOES_NOT_EXIST").returncode == 1


def test_redact_masks_every_secret(root):
    run(root, "init")
    vals = values(root)
    payload = f"boot with {vals['AEGIS_OPERATOR_API_KEY']} and {vals['AEGIS_SSH_SENSOR_API_KEY']} done\nAEGIS_RETENTION_DAYS=30\n"
    result = subprocess.run([sys.executable, str(TOOL), "--root", str(root), "redact"], input=payload,
                            capture_output=True, text=True)
    assert vals["AEGIS_OPERATOR_API_KEY"] not in result.stdout
    assert vals["AEGIS_SSH_SENSOR_API_KEY"] not in result.stdout
    assert "***" in result.stdout and "AEGIS_RETENTION_DAYS=30" in result.stdout


def test_port_conflict_detected_and_remapped(root):
    run(root, "init")
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        port = busy.getsockname()[1]
        text = re.sub(r"^AEGIS_PUBLIC_WEB_PORT=.*$", f"AEGIS_PUBLIC_WEB_PORT={port}", (root / ".env").read_text(), flags=re.M)
        (root / ".env").write_text(text)
        assert run(root, "ports").returncode == 1
        assert run(root, "ports", "--ignore-listening").returncode == 0  # stack already owns it
        remap = run(root, "ports", "--remap")
        assert remap.returncode == 0 and "AEGIS_PUBLIC_WEB_PORT" in remap.stdout
        new = int(values(root)["AEGIS_PUBLIC_WEB_PORT"])
        assert new != port
        assert run(root, "ports").returncode == 0


def test_env_example_stays_in_sync_with_compose(root):
    """Every compose-referenced AEGIS_ variable is documented in .env.example (no silent drift)."""
    _, referenced = env_tool.compose_variables(root)
    documented = env_tool._known_from_example(root)
    missing = {v for v in referenced if v.startswith("AEGIS_")} - documented
    assert not missing, f"undocumented in .env.example: {sorted(missing)}"


def test_describe_lists_required_optional_json_and_empty(root):
    out = run(root, "describe").stdout
    assert "AEGIS_OPERATOR_API_KEY" in out and "auto-generated" in out
    assert "EMPTY by default" in out and "JSON object" in out and "OPTIONAL" in out
    assert json.loads('{"ok": true}')  # sanity


def test_init_enables_the_bait_seed_once_and_keeps_it(root):
    run(root, "init")
    first = env_tool.parse_env((root / ".env").read_text())[0]["AEGIS_HONEYTOKEN_SEED"]
    assert len(first) >= 32 and not env_tool.is_placeholder(first)
    run(root, "init")
    assert env_tool.parse_env((root / ".env").read_text())[0]["AEGIS_HONEYTOKEN_SEED"] == first


def test_redact_masks_previous_and_individual_rotation_keys(root):
    run(root, "init")
    secrets = ["previous-key-secret", "alice-secret-current", "alice-secret-previous", "sensor-rotation-key"]
    with (root / ".env").open("a") as env:
        env.write(f"\nAEGIS_OPERATOR_API_KEY_PREVIOUS={secrets[0]}\n")
        env.write("AEGIS_OPERATOR_KEYS=" + json.dumps({"alice": secrets[1:3]}) + "\n")
        env.write("AEGIS_SENSOR_KEYS=" + json.dumps({"remote": secrets[3]}) + "\n")
    result = subprocess.run([sys.executable, str(TOOL), "--root", str(root), "redact"],
                            input=" ".join(secrets) + "\n", capture_output=True, text=True, check=True)
    assert result.stdout == "*** *** *** ***\n"
