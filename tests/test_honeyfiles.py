"""Honeyfiles + honeytoken as default bait: planted content, detection, and the installer seed."""
from __future__ import annotations

import json

import pytest

from aegis_nexus import honeyfiles
from aegis_nexus.detection import DetectionEngine
from aegis_nexus.honeytokens import honeytoken_credential

SEED = "unit-test-honeyfile-seed"


def _command(text, **extra):
    return {"id": "e1", "event_type": "command", "observed": {"source_ip": "203.0.113.9", "command": text}, **extra}


def _web(path):
    return {"id": "e2", "event_type": "web.request", "observed": {"source_ip": "203.0.113.9", "path": path}}


def test_no_bait_without_a_seed(monkeypatch):
    monkeypatch.delenv("AEGIS_HONEYTOKEN_SEED", raising=False)
    assert honeyfiles.ssh_honeyfiles("svc") == {}
    assert honeyfiles.web_honeyfiles() == {}
    assert honeyfiles.match_honeyfile(_command("cat passwords.txt")) is None
    findings = DetectionEngine().evaluate(_command("cat passwords.txt"))
    assert "honeyfile_access" not in {f["rule_id"] for f in findings}


def test_bait_embeds_the_honeytoken_and_is_deployment_specific(monkeypatch):
    monkeypatch.setenv("AEGIS_HONEYTOKEN_SEED", SEED)
    token = honeytoken_credential()
    files = honeyfiles.ssh_honeyfiles("svc")
    assert set(files) == {f"/home/svc/{rel}" for rel in honeyfiles.SSH_RELATIVE_PATHS}
    assert token.password in files["/home/svc/passwords.txt"]
    assert "AKIA" in files["/home/svc/.aws/credentials"]
    assert set(honeyfiles.web_honeyfiles()) == set(honeyfiles.WEB_PATHS)
    first = files["/home/svc/.aws/credentials"]
    monkeypatch.setenv("AEGIS_HONEYTOKEN_SEED", SEED + "-other")
    assert honeyfiles.ssh_honeyfiles("svc")["/home/svc/.aws/credentials"] != first


@pytest.mark.parametrize("command", [
    "cat passwords.txt", "cat ~/.aws/credentials", "cat /home/svcops/.backup-service.env",
    "less ./passwords.txt", "cp passwords.txt /tmp/x", "cat 'passwords.txt'",
])
def test_shell_access_to_a_bait_file_is_high_severity(monkeypatch, command):
    monkeypatch.setenv("AEGIS_HONEYTOKEN_SEED", SEED)
    findings = DetectionEngine().evaluate(_command(command))
    finding = next(f for f in findings if f["rule_id"] == "honeyfile_access")
    assert finding["severity"] == "high"
    dumped = json.dumps(finding)
    assert honeytoken_credential().password not in dumped, "the finding must never carry the bait content"


@pytest.mark.parametrize("command", ["ls", "cat readme.txt", "cat mypasswords.txt.bak2", "echo hello"])
def test_ordinary_commands_do_not_trigger(monkeypatch, command):
    monkeypatch.setenv("AEGIS_HONEYTOKEN_SEED", SEED)
    assert honeyfiles.match_honeyfile(_command(command)) is None


def test_web_bait_is_medium_and_other_paths_are_ignored(monkeypatch):
    monkeypatch.setenv("AEGIS_HONEYTOKEN_SEED", SEED)
    hit = next(f for f in DetectionEngine().evaluate(_web("/.env")) if f["rule_id"] == "honeyfile_access")
    assert hit["severity"] == "medium"
    assert honeyfiles.match_honeyfile(_web("/")) is None
    assert honeyfiles.match_honeyfile(_web("/.env.example")) is None


def test_simulation_events_use_the_public_fixture_without_a_seed(monkeypatch):
    monkeypatch.delenv("AEGIS_HONEYTOKEN_SEED", raising=False)
    event = _command("cat passwords.txt", derived={"data_mode": "simulation"})
    finding = next(f for f in DetectionEngine().evaluate(event) if f["rule_id"] == "honeyfile_access")
    assert finding["rule_id"] == "honeyfile_access"


def test_ssh_decoy_serves_and_lists_the_bait(monkeypatch):
    monkeypatch.setenv("AEGIS_HONEYTOKEN_SEED", SEED)
    monkeypatch.delenv("AEGIS_DECOY_PERSONA_JSON", raising=False)
    monkeypatch.delenv("AEGIS_DECOY_PERSONA_FILE", raising=False)
    from aegis_nexus.sensors import ssh_decoy as ssh
    from aegis_nexus.sensors.persona import load_persona
    persona = load_persona()  # the decoy computes this once at import; here with the seed set
    monkeypatch.setattr(ssh, "PERSONA", persona)
    monkeypatch.setattr(ssh, "FAKE_FILES", persona.fake_files)
    token = honeytoken_credential()
    assert token.password in ssh._fake_command("cat passwords.txt")
    assert "aws_access_key_id" in ssh._fake_command("cat ~/.aws/credentials")
    assert ".backup-service.env" in ssh._fake_command("ls -la")
    assert ".aws" in ssh._fake_command("ls -la")
    plain = ssh._fake_command("ls")
    assert "passwords.txt" in plain and ".aws" not in plain
    assert "No such file" in ssh._fake_command("cat nothing.txt")


def test_web_decoy_serves_bait_only_when_enabled(monkeypatch):
    from flask import Flask

    from aegis_nexus.sensors import web_decoy
    emitted: list = []
    monkeypatch.setattr(web_decoy.sensor, "emit", lambda *a, **k: emitted.append(a))

    monkeypatch.delenv("AEGIS_HONEYTOKEN_SEED", raising=False)
    off = Flask("off")
    web_decoy._register_honeyfiles(off)
    assert off.test_client().get("/.env").status_code == 404

    monkeypatch.setenv("AEGIS_HONEYTOKEN_SEED", SEED)
    on = Flask("on")
    web_decoy._register_honeyfiles(on)
    response = on.test_client().get("/.env")
    assert response.status_code == 200 and response.mimetype == "text/plain"
    assert honeytoken_credential().password in response.get_data(as_text=True)
    assert any(call[0] == "web.request" and call[1]["path"] == "/.env" for call in emitted)
    assert on.test_client().get("/backup/backup.sql").status_code == 200
