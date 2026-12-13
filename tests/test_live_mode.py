"""Tests of scripts/aegis_live.sh (aegisctl live) with fake docker, ss, iptables and sudo.

Proven here: the audit/enable/disable logic, refusal paths, rollback and that .env is only
changed when every precondition holds. NOT proven: real iptables rules, real Docker port
publishing and the provider firewall — those need a real host (see ROADMAP deferred checks).
"""
from __future__ import annotations

import json
import re
import stat
import subprocess

import pytest

from test_installer import mark_stack_running, seed_env

FAKE_SS = r'''#!/usr/bin/env python3
import json, os, re, sys
repo = os.environ["FAKE_REPO"]
state = json.load(open(os.environ["FAKE_STATE"]))
calls = open(os.environ["FAKE_CALLS"]).read()
env = dict(re.findall(r"^([A-Z0-9_]+)=(.*)$", open(repo + "/.env").read(), re.M))
rows = list(state.get("extra", []))
up = any(l.startswith("compose") and " up" in l for l in calls.splitlines())
if up:
    bind = env.get("AEGIS_SENSOR_BIND", "127.0.0.1")
    defaults = {"SSH": 2222, "WEB": 8080, "FTP": 2121, "FTP_DATA": 2122, "TELNET": 2323, "SMTP": 2525, "REDIS": 6379, "MYSQL": 3306, "SMB": 445}
    for k, d in defaults.items():
        rows.append(f"{bind}:{env.get('AEGIS_PUBLIC_' + k + '_PORT', d)}")
    rows.append(("0.0.0.0" if state.get("console_exposed_after_up") else "127.0.0.1") + ":" + env.get("AEGIS_CONSOLE_PORT", "8600"))
for r in rows:
    print(f"LISTEN 0 4096 {r} 0.0.0.0:*")
'''
FAKE_IPTABLES = '''#!/usr/bin/env bash
[ -f "$FAKE_GUARD" ] && echo "-A DOCKER-USER -j AEGIS_NEXUS_EGRESS"
echo "-A DOCKER-USER -j RETURN"
'''
FAKE_SUDO = '''#!/usr/bin/env bash
[ "$1" = "-n" ] && shift
exec "$@"
'''
GUARD_STUB = '''#!/usr/bin/env bash
[ -n "${FAKE_GUARD_FAIL:-}" ] && { echo "iptables unavailable" >&2; exit 1; }
if [ "$1" = install ]; then : > "$FAKE_GUARD"; fi
exit 0
'''


def _exe(path, text):
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


@pytest.fixture()
def live(request):
    box = request.getfixturevalue("box")
    seed_env(box, 18600)
    for name, text in (("ss", FAKE_SS), ("iptables", FAKE_IPTABLES), ("sudo", FAKE_SUDO)):
        _exe(box["bin"] / name, text)
    _exe(box["repo"] / "scripts" / "egress_guard.sh", GUARD_STUB)
    box["guard"] = box["tmp"] / "guard.installed"
    return box


def run_live(box, *args, state=None, env_extra=None, stdin=""):
    st = {"mode": "ok"}
    st.update(state or {})
    box["state"].write_text(json.dumps(st))
    env = {
        "PATH": str(box["bin"]), "HOME": str(box["tmp"]), "FAKE_STATE": str(box["state"]), "FAKE_CALLS": str(box["calls"]),
        "FAKE_REPO": str(box["repo"]), "FAKE_GUARD": str(box["guard"]), "AEGIS_WAIT_GRACE": "0", "AEGIS_SETTLE": "0",
        "AEGIS_POLL": "1", "NO_COLOR": "1", "LANG": "C",
    }
    env.update(env_extra or {})
    return subprocess.run(["bash", str(box["repo"] / "scripts" / "aegis_live.sh"), "--lang", "en", *args], cwd=box["repo"],
                          env=env, capture_output=True, text=True, timeout=120, input=stdin)


def env_val(box, name):
    m = re.search(rf"^{name}=(.*)$", (box["repo"] / ".env").read_text(), re.M)
    return m.group(1) if m else ""


def compose_ups(box):
    return [l for l in box["calls"].read_text().splitlines() if l.startswith("compose") and " up" in l]


def test_check_passes_on_fresh_install_with_guard_warning(live):
    out = run_live(live, "check")
    assert out.returncode == 0, out.stdout + out.stderr
    assert "Console on loopback only" in out.stdout and "Ready for ./aegisctl live enable" in out.stdout
    assert "Egress guard NOT installed" in out.stderr


def test_check_blocks_when_console_is_reachable_from_outside(live):
    out = run_live(live, "check", state={"extra": ["0.0.0.0:18600"]})
    assert out.returncode == 1 and "console" in out.stderr.lower() and "NOT continue" in out.stderr


def test_check_blocks_on_foreign_service_using_a_decoy_port(live):
    out = run_live(live, "check", state={"extra": ["0.0.0.0:8080"]})
    assert out.returncode == 1 and "Port 8080 (web) is already used" in out.stderr
    # The failure must say how to find the owner and how to move to a free port (owner report, 2026-12-13).
    assert "ss -ltnp" in out.stdout and "./aegisctl ports --remap" in out.stdout


def test_check_rejects_invalid_env(live):
    env = live["repo"] / ".env"
    env.write_text(re.sub(r"^AEGIS_OPERATOR_API_KEY=.*$", "AEGIS_OPERATOR_API_KEY=change-me", env.read_text(), flags=re.M))
    out = run_live(live, "check")
    assert out.returncode == 1 and ".env invalid" in out.stderr


def test_enable_installs_guard_exposes_decoys_and_keeps_console_private(live):
    out = run_live(live, "enable", "--yes")
    assert out.returncode == 0, out.stdout + out.stderr
    assert live["guard"].exists()
    assert env_val(live, "AEGIS_SENSOR_BIND") == "0.0.0.0"
    assert compose_ups(live)
    assert "Decoys exposed, console private" in out.stdout
    # real attackers scan the standard ports: free ones are adopted automatically on go-live
    assert "22/tcp" in out.stdout and "80/tcp" in out.stdout and "Never open the console port (18600)" in out.stdout
    assert [env_val(live, v) for v in ("AEGIS_PUBLIC_SSH_PORT", "AEGIS_PUBLIC_WEB_PORT", "AEGIS_PUBLIC_FTP_PORT",
                                       "AEGIS_PUBLIC_TELNET_PORT", "AEGIS_PUBLIC_SMTP_PORT")] == ["22", "80", "21", "23", "25"]
    assert "-L 8600:127.0.0.1:18600" in out.stdout
    state = (live["repo"] / ".aegis" / "live.state").read_text()
    assert "prev_bind=127.0.0.1" in state
    assert oct((live["repo"] / ".env").stat().st_mode & 0o777) == "0o600"


def test_enable_without_confirmation_changes_nothing(live):
    out = run_live(live, "enable")  # no --yes, stdin empty => default "no"
    assert out.returncode != 0 and "Cancelled" in out.stderr
    assert env_val(live, "AEGIS_SENSOR_BIND") == "127.0.0.1"
    assert not compose_ups(live) and not live["guard"].exists()


def test_enable_refuses_when_guard_cannot_be_installed(live):
    out = run_live(live, "enable", "--yes", env_extra={"FAKE_GUARD_FAIL": "1"})
    assert out.returncode != 0 and "Egress guard not installed: not exposing" in out.stderr
    assert env_val(live, "AEGIS_SENSOR_BIND") == "127.0.0.1" and not compose_ups(live)


def test_enable_reverts_when_console_would_be_exposed(live):
    out = run_live(live, "enable", "--yes", state={"console_exposed_after_up": True})
    assert out.returncode != 0 and "THE CONSOLE IS EXPOSED" in out.stderr
    assert env_val(live, "AEGIS_SENSOR_BIND") == "127.0.0.1"


def test_enable_ssh_22_refused_while_real_sshd_holds_port_22(live):
    out = run_live(live, "enable", "--yes", "--ssh-22", state={"extra": ["0.0.0.0:22"]})
    assert out.returncode != 0 and "Port 22 is busy" in out.stderr
    assert env_val(live, "AEGIS_PUBLIC_SSH_PORT") != "22" and env_val(live, "AEGIS_SENSOR_BIND") == "127.0.0.1"


def test_enable_ssh_22_when_free_then_disable_restores_everything(live):
    assert run_live(live, "enable", "--yes", "--ssh-22").returncode == 0
    assert env_val(live, "AEGIS_PUBLIC_SSH_PORT") == "22" and env_val(live, "AEGIS_SENSOR_BIND") == "0.0.0.0"
    out = run_live(live, "disable")
    assert out.returncode == 0, out.stdout + out.stderr
    assert env_val(live, "AEGIS_SENSOR_BIND") == "127.0.0.1"
    assert env_val(live, "AEGIS_PUBLIC_SSH_PORT") in ("2222", "")


def test_status_lists_listeners(live):
    mark_stack_running(live)
    out = run_live(live, "status")
    assert out.returncode == 0 and "AEGIS_SENSOR_BIND = 127.0.0.1" in out.stdout and "console" in out.stdout


def test_enable_keeps_a_lab_port_when_the_standard_one_is_taken_and_disable_restores_all(live):
    # the host's real sshd holds 22: the SSH decoy must stay on 2222 and say how to receive real SSH attempts
    out = run_live(live, "enable", "--yes", state={"extra": ["0.0.0.0:22"]})
    assert out.returncode == 0, out.stdout + out.stderr
    assert env_val(live, "AEGIS_PUBLIC_SSH_PORT") == "2222" and env_val(live, "AEGIS_PUBLIC_WEB_PORT") == "80"
    assert "SSH decoy" in out.stdout or "ssh stays on 2222" in out.stdout
    assert "forward external 22 to 2222" in out.stdout
    off = run_live(live, "disable", state={"extra": ["0.0.0.0:22"]})
    assert off.returncode == 0, off.stdout + off.stderr
    assert env_val(live, "AEGIS_SENSOR_BIND") == "127.0.0.1"
    assert [env_val(live, v) for v in ("AEGIS_PUBLIC_SSH_PORT", "AEGIS_PUBLIC_WEB_PORT", "AEGIS_PUBLIC_FTP_PORT",
                                       "AEGIS_PUBLIC_TELNET_PORT", "AEGIS_PUBLIC_SMTP_PORT")] == ["2222", "8080", "2121", "2323", "2525"]


def test_enable_respects_an_operator_chosen_port(live):
    env = live["repo"] / ".env"
    env.write_text(re.sub(r"^AEGIS_PUBLIC_WEB_PORT=.*$", "AEGIS_PUBLIC_WEB_PORT=8081", env.read_text(), flags=re.M))
    out = run_live(live, "enable", "--yes")
    assert out.returncode == 0, out.stdout + out.stderr
    assert env_val(live, "AEGIS_PUBLIC_WEB_PORT") == "8081"
