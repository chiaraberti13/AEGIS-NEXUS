"""End-to-end tests of install.sh / aegisctl with a fake `docker` and a fake console.

Real Docker is not used: the shim records every call and simulates the scenarios the
real Ubuntu 25.10 installation hit (no Docker, no socket permission, a collector that
crash-loops on AEGIS_OPERATOR_KEYS, busy ports, re-runs). What is NOT proven here is
the container build/runtime itself; that is covered by the Docker smoke test on a real host.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SERVICES = ["collector", "ssh-decoy", "web-decoy", "legacy-decoy", "smtp-decoy", "redis-decoy", "mysql-decoy", "smb-decoy"]

FAKE_DOCKER = r'''#!/usr/bin/env python3
import json, os, sys
state = json.load(open(os.environ["FAKE_STATE"]))
calls = os.environ["FAKE_CALLS"]
args = sys.argv[1:]
open(calls, "a").write(" ".join(args) + "\n")
mode = state.get("mode", "ok")
services = %(services)s
def ps_rows():
    rows = []
    for s in services:
        row = {"Service": s, "State": "running", "Health": "healthy" if s == "collector" else ""}
        if mode == "crashloop" and s == "collector":
            row.update({"State": "restarting", "Health": ""})
        rows.append(row)
    return rows
if args[:1] == ["info"]:
    if mode == "noperm":
        sys.stderr.write("permission denied while trying to connect to the Docker daemon socket\n"); sys.exit(1)
    sys.exit(0)
if args[:1] == ["--version"]:
    print("Docker version 27.0.0, build fake"); sys.exit(0)
if args[:1] == ["buildx"]:
    sys.exit(0 if state.get("buildx", True) else 1)
if args[:1] == ["inspect"]:
    print("collector 0"); sys.exit(0)
if args[:1] == ["compose"]:
    rest = [a for a in args[1:] if a not in ("--project-directory",) and not a.startswith("/")]
    if "version" in rest:
        print("5.0.0" if "--short" in rest else "Docker Compose version v5.0.0"); sys.exit(0)
    if "config" in rest:
        if "--format" in rest and "json" in rest:
            host_ip = "0.0.0.0" if mode == "exposed-config" else "127.0.0.1"
            print(json.dumps({"services": {s: {"ports": [{"host_ip": host_ip}]} for s in services}}))
        sys.exit(0)
    if "exec" in rest and "aegis_nexus.setup_token" in rest:
        print("fake-one-time-token-0123456789")
        sys.exit(0)
    if "build" in rest:
        if mode == "buildfail":
            sys.stderr.write("failed to solve: boom\n"); sys.exit(1)
        sys.exit(0)
    if "up" in rest:
        sys.exit(0)
    if "ps" in rest:
        if "-q" in rest:
            if any(" up" in line and line.startswith("compose") for line in open(calls)):
                print("abc123")
            sys.exit(0)
        rows = ps_rows()
        if "collector" in rest and "--format" in rest:
            rows = [r for r in rows if r["Service"] == "collector"]
        print("\n".join(json.dumps(r, separators=(",", ":")) for r in rows)); sys.exit(0)
    if "logs" in rest:
        if mode == "crashloop":
            sys.stdout.write("collector-1  | ValueError: AEGIS_OPERATOR_KEYS must be valid JSON (an object such as ...)\n"
                             "collector-1  | gunicorn.errors.HaltServer: <HaltServer 'Worker failed to boot.' 3>\n"
                             "collector-1  | leaked %(leak)s here\n")
        sys.exit(0)
    sys.exit(0)
sys.exit(0)
''' % {"services": json.dumps(SERVICES), "leak": "@LEAK@"}


class Console(BaseHTTPRequestHandler):
    key = ""

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/health":
            self._send(200, '{"status":"ok"}')
        elif self.path == "/":
            self._send(200, "<html></html>")
        elif self.path.startswith("/api/v1/operator/status"):
            ok = self.headers.get("X-Aegis-Operator-Key") == Console.key
            self._send(200, json.dumps({"authenticated": ok, "configured": True, "required": True}))
        elif self.path.startswith("/api/v1/sensors/health"):
            self._send(200, json.dumps({"sensors": [{"sensor_id": "ssh-decoy-01"}]}))
        else:
            self._send(404, "{}")

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def box(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    for name in ("install.sh", "aegisctl", "docker-compose.yml", ".env.example"):
        shutil.copy(ROOT / name, repo / name)
    shutil.copytree(ROOT / "scripts", repo / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
    bindir = tmp_path / "bin"
    bindir.mkdir()
    # Minimal PATH: only the tools the scripts may use, so "no docker" is reproducible.
    for tool in ("bash", "env", "python3", "curl", "awk", "sed", "grep", "df", "uname", "id", "date", "mkdir", "chmod", "cat",
                 "tr", "tail", "head", "sort", "du", "cut", "nproc", "sleep", "od", "seq", "dirname", "tee", "wc", "mktemp",
                 "cp", "mv", "rm", "git", "stat", "basename", "gzip", "sudo"):
        # Prefer the system binary over wrapper shims that may precede it in PATH.
        found = next((c for c in (f"/usr/bin/{tool}", f"/bin/{tool}") if os.access(c, os.X_OK)), None) or shutil.which(tool)
        if found and tool != "sudo":
            (bindir / tool).symlink_to(found)
    state = tmp_path / "state.json"
    calls = tmp_path / "calls.log"
    state.write_text(json.dumps({"mode": "ok"}))
    calls.write_text("")
    docker = bindir / "docker"
    docker.write_text(FAKE_DOCKER)
    docker.chmod(0o755)
    return {"repo": repo, "bin": bindir, "state": state, "calls": calls, "tmp": tmp_path}


def run_install(box, *args, mode="ok", with_docker=True, env_extra=None, input_text=None):
    box["state"].write_text(json.dumps({"mode": mode}))
    if not with_docker and (box["bin"] / "docker").exists():
        (box["bin"] / "docker").unlink()
    env = {
        "PATH": str(box["bin"]), "HOME": str(box["tmp"]), "FAKE_STATE": str(box["state"]), "FAKE_CALLS": str(box["calls"]),
        "AEGIS_GEOIP_DBIP_BASE_URL": "http://127.0.0.1:9/free", "AEGIS_WAIT_GRACE": "0", "AEGIS_SETTLE": "0", "AEGIS_POLL": "1", "NO_COLOR": "1", "LANG": "C",
    }
    env.update(env_extra or {})
    return subprocess.run(["bash", str(box["repo"] / "install.sh"), "--lang", "en", *args], cwd=box["repo"], env=env,
                          capture_output=True, text=True, timeout=120, input=input_text or "")


def calls(box):
    return box["calls"].read_text()


def verbs(box):
    """Compose sub-commands invoked so far (tokens of `docker compose ...` lines)."""
    found = set()
    for line in calls(box).splitlines():
        tokens = line.split()
        if tokens[:1] == ["compose"]:
            found.update(tokens[1:])
    return found


@pytest.fixture()
def console(box):
    server = HTTPServer(("127.0.0.1", 0), Console)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()


def mark_stack_running(box):
    """Simulate a stack that already owns the console port (the fake console stands in for it)."""
    with open(box["calls"], "a") as handle:
        handle.write("compose --project-directory x up -d\n")


def seed_env(box, port):
    subprocess.run([sys.executable, str(box["repo"] / "scripts" / "aegis_env.py"), "--root", str(box["repo"]), "init"], check=True,
                   capture_output=True)
    env = box["repo"] / ".env"
    text = re.sub(r"^AEGIS_CONSOLE_PORT=.*$", f"AEGIS_CONSOLE_PORT={port}", env.read_text(), flags=re.M)
    env.write_text(text)
    key = re.search(r"^AEGIS_OPERATOR_API_KEY=(.*)$", text, re.M).group(1)
    Console.key = key
    return key


def test_no_docker_fails_clearly_and_installs_nothing_with_yes(box):
    result = run_install(box, "--yes", with_docker=False)
    out = result.stdout + result.stderr
    assert result.returncode == 20
    assert "Docker/Compose V2 required" in out and "--install-docker" in out
    assert not (box["repo"] / ".env").exists()  # nothing touched before prerequisites are met


def test_docker_permission_denied_without_sudo_explains_options(box):
    result = run_install(box, "--yes", mode="noperm")
    out = result.stdout + result.stderr
    assert result.returncode == 23
    assert "cannot use the Docker socket" in out and "docker group" in out and "root on the host" in out


def test_check_mode_is_read_only(box):
    result = run_install(box, "--check")
    assert result.returncode == 0, result.stdout + result.stderr
    assert not (box["repo"] / ".env").exists() and not (box["repo"] / ".aegis").exists()
    assert "up" not in verbs(box)


def test_check_mode_does_not_authorize_package_install_even_with_flag():
    result = _run_bash('AEGIS_ROOT=. ; . scripts/lib/preflight.sh; CHECK_ONLY=1; ALLOW_INSTALL_DOCKER=1; allow_privileged_install x x')
    assert result.returncode == 1


def test_fresh_install_prepares_env_without_manual_steps(box):
    result = run_install(box, "--yes", "--no-start")
    assert result.returncode == 0, result.stdout + result.stderr
    env = (box["repo"] / ".env").read_text()
    assert not re.search(r"=\s*change-me", env)
    assert (os.stat(box["repo"] / ".env").st_mode & 0o777) == 0o600
    assert "config" in verbs(box) and "up" not in verbs(box)


def test_full_install_reports_console_login_and_never_prints_secrets(box, console):
    key = seed_env(box, console)
    mark_stack_running(box)
    result = run_install(box, "--yes")
    out = result.stdout + result.stderr
    assert result.returncode == 0, out
    assert f"http://127.0.0.1:{console}" in out
    assert "AEGIS_OPERATOR_API_KEY" in out and "NOT your OS password" in out and "./aegisctl key" in out
    assert "Operator credential verified" in out
    assert key not in out
    assert "#setup=" not in out
    assert key not in (box["repo"] / ".aegis" / "install.log").read_text()
    assert (os.stat(box["repo"] / ".aegis").st_mode & 0o777) == 0o700
    assert "127.0.0.1 only" in out


def test_install_stops_before_browser_open_if_operator_key_fails(box, console):
    seed_env(box, console)
    mark_stack_running(box)
    Console.key = "different-key"
    result = run_install(box, "--yes", "--no-geoip")
    assert result.returncode == 54, result.stdout + result.stderr
    assert "Operator authentication not verified" in result.stderr
    assert "setup_token" not in calls(box)


def test_rerun_is_idempotent_and_preserves_config(box, console):
    seed_env(box, console)
    mark_stack_running(box)
    first = run_install(box, "--yes")
    assert first.returncode == 0, first.stdout + first.stderr
    before = (box["repo"] / ".env").read_text()
    second = run_install(box, "--yes")
    assert second.returncode == 0
    assert (box["repo"] / ".env").read_text() == before
    assert "kept (8)" in second.stdout or "Valid keys already present" in second.stdout
    assert "down" not in verbs(box) and "-v" not in verbs(box) and "--volumes" not in verbs(box)  # never destroys volumes


def test_invalid_operator_keys_aborts_before_any_container_is_touched(box):
    run_install(box, "--yes", "--no-start")
    env = box["repo"] / ".env"
    env.write_text(re.sub(r"^AEGIS_OPERATOR_KEYS=.*$", "AEGIS_OPERATOR_KEYS=not-json", env.read_text(), flags=re.M))
    box["calls"].write_text("")
    result = run_install(box, "--yes")
    out = result.stdout + result.stderr
    assert result.returncode == 40
    assert "must be empty" in out or "leave AEGIS_OPERATOR_KEYS empty" in out
    assert "aegisctl env-fix" in out
    assert not ({"up", "build"} & verbs(box))


def test_crash_looping_collector_is_diagnosed_with_redacted_logs(box, console):
    key = seed_env(box, console)
    leak = FAKE_DOCKER  # keep linter quiet
    del leak
    box["docker_leak"] = key
    # Make the fake logs leak the real key to prove redaction.
    shim = box["bin"] / "docker"
    shim.write_text(shim.read_text().replace("@LEAK@", key))
    result = run_install(box, "--yes", mode="crashloop")
    out = result.stdout + result.stderr
    assert result.returncode == 52
    assert "collector" in out and "Restarting" in out
    assert "AEGIS_OPERATOR_KEYS holds a non-JSON value" in out
    assert "gunicorn" in out.lower()
    assert key not in out, "secret leaked in diagnostics"
    assert "***" in out


def test_build_failure_shows_log_tail_and_exit_code(box):
    seed_env(box, free_port())
    result = run_install(box, "--yes", mode="buildfail")
    assert result.returncode == 50 and "failed to solve" in (result.stdout + result.stderr)


def test_busy_ports_are_remapped_not_fatal(box):
    run_install(box, "--yes", "--no-start")
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        port = busy.getsockname()[1]
        env = box["repo"] / ".env"
        env.write_text(re.sub(r"^AEGIS_PUBLIC_WEB_PORT=.*$", f"AEGIS_PUBLIC_WEB_PORT={port}", env.read_text(), flags=re.M))
        result = run_install(box, "--yes", "--no-start")
        assert result.returncode == 0, result.stdout + result.stderr
        assert "AEGIS_PUBLIC_WEB_PORT" in result.stdout
        assert f"AEGIS_PUBLIC_WEB_PORT={port}" not in env.read_text()


def test_install_exposure_option_is_rejected(box):
    result = run_install(box, "--yes", "--expose-sensors")
    assert result.returncode == 64
    assert "cannot expose decoys" in result.stderr
    assert not (box["repo"] / ".env").exists() and "up" not in verbs(box)


def test_install_rejects_an_existing_exposed_configuration(box, console):
    seed_env(box, console)
    path = box["repo"] / ".env"
    configured = re.sub(r"^AEGIS_SENSOR_BIND=.*$", "AEGIS_SENSOR_BIND=0.0.0.0", path.read_text(), flags=re.M)
    path.write_text(configured)
    result = run_install(box, "--yes")
    assert result.returncode == 42
    assert "live disable" in result.stderr and path.read_text() == configured
    assert not ({"up", "build"} & verbs(box))


def test_install_rejects_public_exported_bind_before_touching_containers(box):
    result = run_install(box, "--yes", env_extra={"AEGIS_SENSOR_BIND": "0.0.0.0"})
    assert result.returncode == 42
    assert "Exported AEGIS_SENSOR_BIND is not loopback" in result.stderr
    assert not ({"up", "build"} & verbs(box))


def test_install_rejects_effective_compose_override_exposure(box):
    result = run_install(box, "--yes", mode="exposed-config")
    assert result.returncode == 42
    assert "resolved Compose configuration" in result.stderr
    assert not ({"up", "build"} & verbs(box))


def test_cli_start_rejects_effective_compose_override_exposure(box, console):
    seed_env(box, console)
    result = run_ctl(box, "start", mode="exposed-config")
    assert result.returncode != 0 and "not confined to loopback" in result.stderr
    assert "up" not in verbs(box)


def test_secure_default_binds_decoys_to_loopback():
    compose = (ROOT / "docker-compose.yml").read_text()
    decoy_ports = re.findall(r'^\s+- "(\$\{AEGIS_SENSOR_BIND:-127\.0\.0\.1\}:\$\{AEGIS_PUBLIC_[A-Z_]+_PORT:-\d+\}:\d+)"', compose, re.M)
    assert len(decoy_ports) == 10
    assert not re.findall(r'^\s+- "\$\{AEGIS_PUBLIC_[A-Z_]+_PORT:-\d+\}:\d+"', compose, re.M)


def run_ctl(box, *args, mode="ok", env_extra=None):
    box["state"].write_text(json.dumps({"mode": mode}))
    env = {"PATH": str(box["bin"]), "HOME": str(box["tmp"]), "FAKE_STATE": str(box["state"]), "FAKE_CALLS": str(box["calls"]),
           "AEGIS_WAIT_GRACE": "0", "AEGIS_SETTLE": "0", "AEGIS_POLL": "1", "NO_COLOR": "1", "LANG": "C"}
    env.update(env_extra or {})
    return subprocess.run(["bash", str(box["repo"] / "aegisctl"), "--lang", "en", *args], cwd=box["repo"], env=env,
                          capture_output=True, text=True, timeout=60)


def test_installer_graphical_login_does_not_log_setup_token(box, console):
    seed_env(box, console)
    mark_stack_running(box)
    browser_call = box["tmp"] / "browser-opening"
    launcher = box["bin"] / "xdg-open"
    launcher.write_text('#!/bin/bash\nprintf "%s" "$1" > "$BROWSER_CALL"\n')
    launcher.chmod(0o755)
    result = run_install(box, "--yes", "--no-geoip", env_extra={"DISPLAY": ":1", "BROWSER_CALL": str(browser_call)})
    out = result.stdout + result.stderr
    assert result.returncode == 0, out
    assert browser_call.read_text() == f"http://127.0.0.1:{console}/#setup=fake-one-time-token-0123456789"
    assert "Console opened in your browser" in out
    assert "fake-one-time-token" not in out
    assert "fake-one-time-token" not in (box["repo"] / ".aegis" / "install.log").read_text()


def test_install_no_open_skips_bootstrap_token_even_on_desktop(box, console):
    seed_env(box, console)
    mark_stack_running(box)
    result = run_install(box, "--yes", "--no-open", "--no-geoip", env_extra={"DISPLAY": ":1"})
    assert result.returncode == 0
    assert "setup_token" not in calls(box)


def test_login_headless_requires_explicit_opt_in_to_print_token(box, console):
    seed_env(box, console)
    refused = run_ctl(box, "login")
    assert refused.returncode != 0 and "--no-open" in refused.stderr
    assert "#setup=" not in refused.stdout
    assert "setup_token" not in calls(box)
    allowed = run_ctl(box, "login", "--no-open")
    assert allowed.returncode == 0
    assert "#setup=fake-one-time-token-0123456789" in allowed.stdout


def test_aegisctl_key_refuses_non_tty_unless_raw(box):
    run_install(box, "--yes", "--no-start")
    refused = run_ctl(box, "key")
    assert refused.returncode != 0 and "--raw" in refused.stderr + refused.stdout
    allowed = run_ctl(box, "key", "--raw")
    key = re.search(r"^AEGIS_OPERATOR_API_KEY=(.*)$", (box["repo"] / ".env").read_text(), re.M).group(1)
    assert key in allowed.stdout


def test_aegisctl_doctor_reports_crash_loop_with_fix_hint(box, console):
    seed_env(box, console)
    shim = box["bin"] / "docker"
    shim.write_text(shim.read_text().replace("@LEAK@", "x"))
    result = run_ctl(box, "doctor", mode="crashloop")
    out = result.stdout + result.stderr
    assert result.returncode == 1
    assert "restarting" in out and "env-fix" in out


def test_aegisctl_stop_never_removes_volumes(box):
    run_install(box, "--yes", "--no-start")
    result = run_ctl(box, "stop")
    assert result.returncode == 0
    assert "down" in verbs(box) and "-v" not in verbs(box) and "--volumes" not in verbs(box)
    assert "KEPT" in result.stdout or "kept" in result.stdout


def test_diag_sensors_reports_health_and_flags_silent():
    payload = json.dumps({"sensors": [
        {"sensor_id": "ssh-decoy-01", "health": "healthy", "heartbeat_state": "fresh", "recent_events": 4, "last_event_at": "2026-12-08T10:00:00Z"},
        {"sensor_id": "smb-decoy-01", "health": "silent", "heartbeat_state": "stale", "recent_events": 0, "last_event_at": None},
    ]})
    tool = ROOT / "scripts" / "aegis_diag.py"
    out = subprocess.run([sys.executable, str(tool), "--lang", "en", "sensors"], input=payload, capture_output=True, text=True)
    assert out.returncode == 3
    assert "✓ ssh-decoy-01" in out.stdout and "✗ smb-decoy-01" in out.stdout and "heartbeat=stale" in out.stdout
    empty = subprocess.run([sys.executable, str(tool), "--lang", "it", "sensors"], input="{}", capture_output=True, text=True)
    assert empty.returncode == 0 and "nessun sensore" in empty.stdout


class _DbipServer(BaseHTTPRequestHandler):
    payload = b""

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/free/dbip-") and self.path.endswith(".mmdb.gz"):
            self.send_response(200)
            self.send_header("Content-Length", str(len(self.payload)))
            self.end_headers()
            self.wfile.write(self.payload)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):
        pass


def test_install_downloads_geoip_by_default_and_enables_overlay(box, console):
    import gzip
    seed_env(box, console)
    mark_stack_running(box)
    _DbipServer.payload = gzip.compress(os.urandom(200_000))
    server = HTTPServer(("127.0.0.1", 0), _DbipServer)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        result = run_install(box, "--yes", env_extra={
            "AEGIS_GEOIP_DBIP_BASE_URL": f"http://127.0.0.1:{server.server_address[1]}/free"})
    finally:
        server.shutdown()
    out = result.stdout + result.stderr
    assert result.returncode == 0, out
    assert (box["repo"] / "geoip" / "GeoLite2-City.mmdb").exists() and (box["repo"] / "geoip" / "GeoLite2-ASN.mmdb").exists()
    assert (box["repo"] / "geoip" / "ATTRIBUTION.txt").exists()
    assert "docker-compose.geoip.yml" in (box["repo"] / ".env").read_text()
    assert "private IPs" in out  # the map expectation is explained


def test_geoip_failure_is_non_blocking_and_no_geoip_skips(box, console):
    seed_env(box, console)
    mark_stack_running(box)
    failed = run_install(box, "--yes")  # base URL points to a dead port
    out = failed.stdout + failed.stderr
    assert failed.returncode == 0, out
    assert "GeoIP not installed (non-blocking)" in out
    assert not (box["repo"] / "geoip" / "GeoLite2-City.mmdb").exists()
    skipped = run_install(box, "--yes", "--no-geoip")
    assert skipped.returncode == 0 and "GeoIP/ASN for the map" not in skipped.stdout + skipped.stderr


@pytest.mark.parametrize("version,codename", [("22.04", "jammy"), ("24.04", "noble"), ("25.04", "plucky"),
                                              ("25.10", "questing"), ("26.04", "resolute"), ("26.10", "future")])
def test_supported_ubuntu_releases_pass_preflight(box, version, codename):
    osrel = box["tmp"] / "os-release"
    osrel.write_text(f'ID=ubuntu\nID_LIKE=debian\nVERSION_ID="{version}"\nVERSION_CODENAME={codename}\nPRETTY_NAME="Ubuntu {version}"\n')
    result = run_install(box, "--check", env_extra={"AEGIS_OS_RELEASE": str(osrel)})
    out = result.stdout + result.stderr
    assert result.returncode == 0, out
    assert f"Ubuntu {version}" in out and "out of support" not in out
    if version == "26.10":
        assert "newer than the last verified release" in out


def test_old_ubuntu_is_warned_not_blocked(box):
    osrel = box["tmp"] / "os-release"
    osrel.write_text('ID=ubuntu\nID_LIKE=debian\nVERSION_ID="20.04"\nPRETTY_NAME="Ubuntu 20.04"\n')
    result = run_install(box, "--check", env_extra={"AEGIS_OS_RELEASE": str(osrel)})
    assert "out of support" in result.stdout + result.stderr


def _run_bash(script):
    import subprocess

    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, cwd=ROOT)


_COMPOSE_STUBS = (
    'AEGIS_ROOT=. ; T(){ echo "$2"; }; info(){ :; }; hint(){ echo "HINT $1"; }; log(){ :; }; '
    '. scripts/lib/preflight.sh; PKG=apt; DOCKER=(docker); ok_flag=/nonexistent; '
    'compose_ok(){ [ -f "$FLAG" ]; }; '
)


def test_compose_fallback_uses_docker_repo_first(tmp_path):
    flag = tmp_path / "ok"
    script = (
        _COMPOSE_STUBS
        + f'FLAG={flag}; compose_install_docker_repo(){{ echo REPO; touch "$FLAG"; }}; '
        'compose_install_binary(){ echo BINARY; }; ensure_compose_plugin; echo rc=$?'
    )
    out = _run_bash(script).stdout
    assert "REPO" in out and "BINARY" not in out and "rc=0" in out


def test_compose_fallback_then_binary_then_manual_hint(tmp_path):
    flag = tmp_path / "ok"
    script = (
        _COMPOSE_STUBS
        + f'FLAG={flag}; compose_install_docker_repo(){{ return 1; }}; '
        'compose_install_binary(){ echo BINARY; touch "$FLAG"; }; ensure_compose_plugin; echo rc=$?'
    )
    assert "BINARY" in _run_bash(script).stdout and "rc=0" in _run_bash(script).stdout
    script = (
        _COMPOSE_STUBS
        + f'FLAG={tmp_path}/never; compose_install_docker_repo(){{ return 1; }}; '
        'compose_install_binary(){ return 1; }; ensure_compose_plugin; echo rc=$?'
    )
    out = _run_bash(script).stdout
    assert "HINT" in out and "docker-compose-plugin" in out and "rc=1" in out


_DIAG_STUBS = (
    'AEGIS_ROOT=. ; T(){ echo "$2"; }; info(){ echo "INFO $*"; }; warn(){ echo "WARN $*"; }; hint(){ echo "HINT $*"; }; '
    'env_value(){ :; }; . scripts/lib/stack.sh; DOCKER=(fakedocker); '
    'dc(){ case "$1" in ps) echo cid123;; exec) return 0;; esac; }; '
    'fakedocker(){ echo "172.31.109.2 "; }; '
)


def test_console_path_diagnosis_blocked_bridge_prints_firewall_fix():
    out = _run_bash(_DIAG_STUBS + 'http_code(){ echo 000; }; console_path_diagnosis').stdout
    assert "ufw insert 1 allow out to 172.31.109.0/24" in out and "ufw insert 1 allow in from 172.31.109.0/24" in out


def test_console_path_diagnosis_direct_ok_points_to_docker_proxy():
    out = _run_bash(_DIAG_STUBS + 'http_code(){ echo 200; }; console_path_diagnosis').stdout
    assert "restart docker" in out and "ufw insert" not in out


def test_http_code_prints_single_000_when_curl_fails():
    out = _run_bash('AEGIS_ROOT=. ; . scripts/lib/stack.sh; http_code http://127.0.0.1:9/x').stdout
    assert out == "000"
