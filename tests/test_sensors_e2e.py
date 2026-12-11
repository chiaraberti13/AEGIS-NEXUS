"""End-to-end sensor tests (ROADMAP IN-22b).

Real sensor processes (``python -m aegis_nexus.sensors.<x>`` / gunicorn for the
web decoy) talk to a real collector over HTTP with signed requests; the tests
drive them with genuine network clients (sockets, paramiko, HTTP multipart) and
read the result back through the operator API.  No mocks, no Docker.

What is NOT covered here (needs real hosts): published ports behind
docker-proxy, DOCKER-USER iptables rules, packet capture with tcpdump.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
from pathlib import Path

import pytest
from werkzeug.serving import make_server

from aegis_nexus.app import create_app
from aegis_nexus.event_chain import verify_chain
from aegis_nexus.security import sign_payload
from aegis_nexus.sensors.mysql_decoy import (  # protocol constants
    CLIENT_CONNECT_WITH_DB,
    CLIENT_PLUGIN_AUTH,
    CLIENT_SECURE_CONNECTION,
)

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX subprocess/socket E2E")

SRC = str(Path(__file__).resolve().parents[1] / "src")
OPERATOR_KEY = "operator-e2e-key-0123456789abcdef"
SENSOR_IDS = (
    "ssh-decoy-01", "web-decoy-01", "legacy-decoy-01", "smtp-decoy-01",
    "redis-decoy-01", "mysql-decoy-01", "smb-decoy-01", "generic-tcp-decoy-01",
)
SENSOR_KEYS = {sid: hashlib.sha256(sid.encode()).hexdigest()[:40] for sid in (*SENSOR_IDS, "suricata-01")}
QUARANTINE_LIMIT = 4096

# Secrets sent to the sensors; none of them may ever be stored in clear
# (FTP/telnet/web/ssh capture a username+password pair by design and are not listed).
HIDDEN = {
    "redis": b"Redis-Pass-ZZZ-4821",
    "smtp": "U01UUC1QYXNzLVpaWi0xMzM3",  # base64 blob sent with AUTH PLAIN
    "mysql": b"MySQL-Scramble-ZZZ-7730-padding",
}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_port(port: int, timeout: float = 60.0) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.3).close()
            return
        except OSError:
            time.sleep(0.15)
    raise AssertionError(f"port {port} never opened")


class Stack:
    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.db = tmp / "collector.db"
        self.quarantine = tmp / "quarantine"
        self.app = create_app({
            "TESTING": False,
            "OPERATOR_API_KEY": OPERATOR_KEY,
            "DATABASE_PATH": str(self.db),
            "QUARANTINE_DIR": str(self.quarantine),
            "BACKUP_DIR": str(tmp / "bk"),
            "PCAP_DIR": str(tmp / "pcap"),
            "SENSOR_KEYS": SENSOR_KEYS,
            "REQUIRE_SENSOR_SIGNATURE": True,  # as shipped in docker-compose.yml / .env.example
        })
        self.server = make_server("127.0.0.1", 0, self.app, threaded=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.procs: list[subprocess.Popen] = []
        self.ports: dict[str, int] = {}
        self.logs: list = []

    def env(self, sensor_id: str, **extra: str) -> dict[str, str]:
        return {
            **os.environ,
            "PYTHONPATH": SRC,
            "AEGIS_COLLECTOR_URL": f"{self.base}/api/v1/events",
            "AEGIS_SENSOR_API_KEY": SENSOR_KEYS[sensor_id],
            "AEGIS_HONEYPOT_ID": sensor_id,
            "AEGIS_QUARANTINE_MAX_BYTES": str(QUARANTINE_LIMIT),
            "AEGIS_SENSOR_TIMEOUT": "10",  # CPU-starved CI must not look like event loss
            **extra,
        }

    def spawn(self, argv: list[str], env: dict[str, str], name: str) -> None:
        log = open(self.tmp / f"{name}.log", "wb")
        self.logs.append(log)
        self.procs.append(subprocess.Popen(argv, env=env, stdout=log, stderr=subprocess.STDOUT))

    def start_all(self) -> None:
        py = sys.executable
        for sensor, module, port_env, bind_env in (
            ("ssh", "ssh_decoy", "AEGIS_SSH_PORT", "AEGIS_SSH_BIND"),
            ("smtp", "smtp_decoy", "AEGIS_SMTP_PORT", "AEGIS_SMTP_BIND"),
            ("redis", "redis_decoy", "AEGIS_REDIS_PORT", "AEGIS_REDIS_BIND"),
            ("mysql", "mysql_decoy", "AEGIS_MYSQL_PORT", "AEGIS_MYSQL_BIND"),
            ("smb", "smb_decoy", "AEGIS_SMB_PORT", "AEGIS_SMB_BIND"),
            ("tcp", "generic_tcp", "AEGIS_GENERIC_TCP_PORT", "AEGIS_GENERIC_TCP_BIND"),
        ):
            port = _free_port()
            self.ports[sensor] = port
            sid = "generic-tcp-decoy-01" if sensor == "tcp" else f"{sensor}-decoy-01"
            self.spawn(
                [py, "-m", f"aegis_nexus.sensors.{module}"],
                self.env(sid, **{port_env: str(port), bind_env: "127.0.0.1"}),
                sensor,
            )
        ftp, data, telnet = _free_port(), _free_port(), _free_port()
        self.ports.update(ftp=ftp, ftp_data=data, telnet=telnet)
        self.spawn(
            [py, "-m", "aegis_nexus.sensors.legacy"],
            self.env("legacy-decoy-01", AEGIS_FTP_PORT=str(ftp), AEGIS_FTP_DATA_PORT=str(data),
                     AEGIS_TELNET_PORT=str(telnet), AEGIS_LEGACY_BIND="127.0.0.1"),
            "legacy",
        )
        web = _free_port()
        self.ports["web"] = web
        self.spawn(
            [py, "-m", "gunicorn", "--bind", f"127.0.0.1:{web}", "--workers", "1", "--threads", "4",
             "aegis_nexus.sensors.web_decoy:app"],
            self.env("web-decoy-01", AEGIS_WEB_PORT=str(web)),
            "web",
        )
        for name in ("ssh", "smtp", "redis", "mysql", "smb", "tcp", "ftp", "telnet", "web"):
            _wait_port(self.ports[name])

    def stop_sensors(self) -> None:
        for proc in self.procs:
            proc.terminate()
        for proc in self.procs:
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
        for log in self.logs:
            log.close()
        self.procs, self.logs = [], []

    def log_tails(self) -> str:
        out = []
        for path in sorted(self.tmp.glob("*.log")):
            text = path.read_text(errors="replace").strip()
            out.append(f"--- {path.name}: {text[-400:] or '(empty)'}")
        return "\n".join(out)

    def stop(self) -> None:
        self.stop_sensors()
        self.server.shutdown()

    def api(self, path: str):
        req = urllib.request.Request(self.base + path, headers={"X-Aegis-Operator-Key": OPERATOR_KEY})
        with urllib.request.urlopen(req, timeout=10) as res:
            return json.load(res)

    def events(self, sensor_id: str, *, source_port: int | None = None, expect: set[str] | None = None,
               timeout: float = 12.0) -> list[dict]:
        """Poll until `expect` event types exist (optionally for one client connection)."""
        end = time.time() + timeout
        found: list[dict] = []
        while time.time() < end:
            items = self.api("/api/v1/events?limit=500")["items"]
            found = [
                e for e in items
                if e["honeypot"] == sensor_id
                and (source_port is None or e["observed"].get("source_port") == source_port or "source_port" not in e["observed"])
            ]
            if expect is None or expect <= {e["event_type"] for e in found}:
                return found
            time.sleep(0.3)
        return found


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    s = Stack(tmp_path_factory.mktemp("sensors-e2e"))
    try:
        # A port picked with bind(0) can be taken by another process before the sensor binds it (an
        # inherent race on a busy CI host): retry with fresh ports and show the sensor logs if it persists.
        for attempt in (1, 2, 3):
            try:
                s.start_all()
                break
            except AssertionError as exc:
                logs = s.log_tails()
                s.stop_sensors()
                if attempt == 3:
                    raise AssertionError(f"sensor stack did not start after 3 attempts: {exc}\n{logs}") from exc
        yield s
    finally:
        s.stop()


def _types(events: list[dict]) -> set[str]:
    return {e["event_type"] for e in events}


def _tcp(port: int) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", port), timeout=8)
    return sock


def _readline(sock: socket.socket) -> bytes:
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = sock.recv(1)
        if not chunk:
            break
        buf += chunk
    return buf


def test_generic_tcp_records_banner_probe_without_storing_content(stack):
    sock = _tcp(stack.ports["tcp"])
    banner = sock.recv(64)
    assert banner.startswith(b"Service ready")
    sock.sendall(b"GET /secret-probe HTTP/1.0\r\n\r\n")
    port = sock.getsockname()[1]
    sock.close()
    events = stack.events("generic-tcp-decoy-01", source_port=port, expect={"connection", "tcp.banner_probe", "connection.closed"})
    probe = next(e for e in events if e["event_type"] == "tcp.banner_probe")
    assert probe["observed"]["source_ip"] == "127.0.0.1"
    assert probe["observed"]["destination_port"] == stack.ports["tcp"]
    assert probe["observed"]["probe"]["content_stored"] is False
    assert probe["observed"]["probe"]["sha256"] == hashlib.sha256(b"GET /secret-probe HTTP/1.0\r\n\r\n").hexdigest()
    assert "secret-probe" not in json.dumps(events)


def test_ftp_credentials_and_upload_are_quarantined_not_executed(stack):
    control = _tcp(stack.ports["ftp"])
    assert _readline(control).startswith(b"220")
    port = control.getsockname()[1]
    control.sendall(b"USER anonymous\r\n")
    assert _readline(control).startswith(b"331")
    control.sendall(b"PASS guest@example.invalid\r\n")
    assert _readline(control).startswith(b"530")
    control.sendall(b"EPSV\r\n")
    reply = _readline(control).decode()
    assert reply.startswith("229")
    data_port = int(reply.split("|||")[1].split("|")[0])
    payload = b"#!/bin/sh\necho SHOULD-NEVER-RUN > /tmp/aegis-e2e-executed\n"
    data = _tcp(data_port)
    data.sendall(payload)
    data.close()
    control.sendall(b"STOR dropper.sh\r\n")
    assert _readline(control).startswith(b"150")
    assert _readline(control).startswith(b"226")
    control.sendall(b"QUIT\r\n")
    control.close()

    events = stack.events("legacy-decoy-01", source_port=port, expect={"credential", "artifact.quarantined"})
    cred = next(e for e in events if e["event_type"] == "credential")
    assert cred["observed"]["credential"]["username"] == "anonymous"
    art = next(e for e in events if e["event_type"] == "artifact.quarantined")["observed"]["artifact"]
    assert art["sha256"] == hashlib.sha256(payload).hexdigest()
    assert art["quarantined"] is True and art["inline_serving"] is False
    stored = stack.quarantine / f"{art['artifact_id']}.bin"
    assert stored.read_bytes() == payload
    assert stat.S_IMODE(stored.stat().st_mode) == 0o600
    assert not os.path.exists("/tmp/aegis-e2e-executed"), "uploaded script must never be executed"


def test_ftp_oversized_upload_is_rejected_and_not_stored(stack):
    control = _tcp(stack.ports["ftp"])
    _readline(control)
    port = control.getsockname()[1]
    control.sendall(b"EPSV\r\n")
    data_port = int(_readline(control).decode().split("|||")[1].split("|")[0])
    before = {p.name for p in stack.quarantine.glob("*")} if stack.quarantine.exists() else set()
    data = _tcp(data_port)
    data.sendall(b"A" * (QUARANTINE_LIMIT + 512))
    data.close()
    control.sendall(b"STOR big.bin\r\n")
    assert _readline(control).startswith(b"150")
    assert _readline(control).startswith(b"552")
    control.close()
    events = stack.events("legacy-decoy-01", source_port=port, expect={"ftp.upload_rejected"})
    rejected = next(e for e in events if e["event_type"] == "ftp.upload_rejected")["observed"]["artifact"]
    assert rejected["quarantined"] is False and rejected["limit"] == QUARANTINE_LIMIT
    after = {p.name for p in stack.quarantine.glob("*")}
    assert after == before


def test_telnet_credential_is_captured(stack):
    sock = _tcp(stack.ports["telnet"])
    sock.recv(256)
    port = sock.getsockname()[1]
    sock.sendall(b"admin\r\n")
    sock.recv(256)
    sock.sendall(b"hunter2\r\n")
    time.sleep(0.4)
    sock.close()
    events = stack.events("legacy-decoy-01", source_port=port, expect={"credential"})
    assert any(e["event_type"] == "credential" and e["observed"]["credential"]["username"] == "admin" for e in events)


def test_telnet_client_that_closes_early_creates_no_fabricated_credential(stack):
    """A scanner that connects and half-closes must not yield an empty credential event.

    Regression for IN-22b: EOF used to be read as an empty username/password, so the
    sensor recorded a credential nobody typed (and raised BrokenPipeError when it
    wrote the prompt to a socket the peer had already closed).
    """
    sock = _tcp(stack.ports["telnet"])
    sock.recv(256)
    port = sock.getsockname()[1]
    sock.shutdown(socket.SHUT_WR)  # EOF to the server while we keep reading
    time.sleep(0.8)
    sock.close()
    events = stack.events("legacy-decoy-01", source_port=port, expect={"connection.closed"})
    assert "connection.closed" in _types(events)
    fabricated = [
        e for e in events
        if e["event_type"] == "credential" and e["observed"].get("source_port") == port
    ]
    assert fabricated == []


def test_smtp_session_never_stores_the_auth_blob(stack):
    sock = _tcp(stack.ports["smtp"])
    _readline(sock)
    port = sock.getsockname()[1]
    for line, prefix in (
        (b"EHLO scanner.invalid\r\n", b"250"),
        (f"AUTH PLAIN {HIDDEN['smtp']}\r\n".encode(), b"535"),
        (b"MAIL FROM:<a@example.invalid>\r\n", b"250"),
        (b"RCPT TO:<b@example.invalid>\r\n", b"250"),
        (b"QUIT\r\n", b"221"),
    ):
        sock.sendall(line)
        reply = b""
        while True:
            reply = _readline(sock)
            if reply[3:4] != b"-":
                break
        assert reply.startswith(prefix), (line, reply)
    sock.close()
    events = stack.events("smtp-decoy-01", source_port=port, expect={"smtp.command", "smtp.auth_attempt", "smtp.envelope"})
    auth = next(e for e in events if e["event_type"] == "smtp.auth_attempt")["observed"]["smtp"]["auth"]
    assert auth["mechanism"] == "PLAIN"
    assert auth["credential_blob_sha256"] == hashlib.sha256(HIDDEN["smtp"].encode()).hexdigest()
    assert HIDDEN["smtp"] not in json.dumps(events)


def _resp(*parts: bytes) -> bytes:
    out = b"*%d\r\n" % len(parts)
    for part in parts:
        out += b"$%d\r\n%s\r\n" % (len(part), part)
    return out


def test_redis_commands_are_logged_and_password_is_hashed(stack):
    sock = _tcp(stack.ports["redis"])
    port = sock.getsockname()[1]
    sock.sendall(_resp(b"PING"))
    assert sock.recv(64) == b"+PONG\r\n"
    sock.sendall(_resp(b"AUTH", HIDDEN["redis"]))
    assert sock.recv(128).startswith(b"-WRONGPASS")
    sock.sendall(_resp(b"CONFIG", b"SET", b"dir", b"/root/.ssh"))
    assert sock.recv(128).startswith(b"-ERR")  # dangerous command is not emulated, not executed
    sock.sendall(_resp(b"QUIT"))
    sock.close()
    events = stack.events("redis-decoy-01", source_port=port, expect={"redis.command", "redis.auth_attempt"})
    auth = next(e for e in events if e["event_type"] == "redis.auth_attempt")["observed"]["redis"]
    assert auth["credential_secret_sha256"] == hashlib.sha256(HIDDEN["redis"]).hexdigest()
    assert HIDDEN["redis"].decode() not in json.dumps(events)
    commands = {e["observed"]["redis"]["command"] for e in events if e["event_type"] == "redis.command"}
    assert {"PING", "CONFIG"} <= commands


def test_mysql_login_stores_username_and_hash_only(stack):
    sock = _tcp(stack.ports["mysql"])
    port = sock.getsockname()[1]
    header = sock.recv(4)
    sock.recv(int.from_bytes(header[:3], "little"))  # server greeting
    flags = CLIENT_SECURE_CONNECTION | CLIENT_CONNECT_WITH_DB | CLIENT_PLUGIN_AUTH | 0x200
    auth = HIDDEN["mysql"]
    body = (
        struct.pack("<IIB", flags, 1 << 24, 45) + b"\x00" * 23
        + b"root\x00" + bytes([len(auth)]) + auth + b"mysql\x00" + b"mysql_native_password\x00"
    )
    sock.sendall(len(body).to_bytes(3, "little") + b"\x01" + body)
    reply = sock.recv(256)
    assert b"Access denied" in reply
    sock.close()
    events = stack.events("mysql-decoy-01", source_port=port, expect={"credential"})
    cred = next(e for e in events if e["event_type"] == "credential")["observed"]
    assert cred["credential"]["username"] == "root"
    assert cred["mysql"]["auth_response_stored"] is False
    assert cred["mysql"]["auth_response_sha256"] == hashlib.sha256(auth).hexdigest()
    assert HIDDEN["mysql"].decode() not in json.dumps(events)


def _smb2(command: int, body: bytes) -> bytes:
    header = (
        b"\xfeSMB" + struct.pack("<H", 64) + b"\x00\x00" + b"\x00" * 4
        + struct.pack("<HH", command, 1) + b"\x00" * 4 + b"\x00" * 4
        + (1).to_bytes(8, "little") + b"\x00" * 4 + b"\x00" * 4 + b"\x00" * 8 + b"\x00" * 16
    )
    payload = header + body
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def _smb_read(sock: socket.socket) -> bytes:
    head = sock.recv(4)
    return sock.recv(int.from_bytes(head[1:4], "big")) if len(head) == 4 else b""


def test_smb_negotiate_and_ntlm_session_setup(stack):
    sock = _tcp(stack.ports["smb"])
    port = sock.getsockname()[1]
    dialects = (0x0202, 0x0210)
    negotiate = struct.pack("<HHHHI", 36, len(dialects), 1, 0, 0) + b"\x11" * 16 + b"\x00" * 8
    negotiate += b"".join(struct.pack("<H", d) for d in dialects)
    sock.sendall(_smb2(0, negotiate))
    assert _smb_read(sock)[:4] == b"\xfeSMB"
    blob = b"NTLMSSP\x00" + b"\x01\x00\x00\x00" + b"\x00" * 16
    security_offset = 64 + 24
    setup = struct.pack("<HBBIIHH", 25, 0, 1, 0, 0, security_offset, len(blob)) + b"\x00" * 8 + blob
    sock.sendall(_smb2(1, setup))
    _smb_read(sock)
    sock.close()
    events = stack.events("smb-decoy-01", source_port=port, expect={"smb.negotiate", "smb.auth_attempt"})
    nego = next(e for e in events if e["event_type"] == "smb.negotiate")["observed"]["smb"]
    assert nego["dialects"] == ["0x0202", "0x0210"] and nego["selected_dialect"] == "0x0210"
    auth = next(e for e in events if e["event_type"] == "smb.auth_attempt")["observed"]["smb"]
    assert auth["auth_mechanism"] == "ntlmssp" and auth["security_blob_stored"] is False


def test_smb_garbage_is_rejected_and_disclosed(stack):
    sock = _tcp(stack.ports["smb"])
    port = sock.getsockname()[1]
    sock.sendall(b"\x00\x00\x00\x40" + b"X" * 64)
    time.sleep(0.5)
    sock.close()
    events = stack.events("smb-decoy-01", source_port=port, expect={"sensor.input_rejected"})
    rejected = next(e for e in events if e["event_type"] == "sensor.input_rejected")
    assert rejected["observed"]["sensor_capture"]["rejected"] is True


def test_ssh_client_authentication_attempt_is_recorded(stack):
    paramiko = pytest.importorskip("paramiko")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    local_port = None
    try:
        sock = _tcp(stack.ports["ssh"])
        local_port = sock.getsockname()[1]
        try:
            client.connect("127.0.0.1", port=stack.ports["ssh"], username="root", password="toor-e2e",
                           sock=sock, allow_agent=False, look_for_keys=False, timeout=10, banner_timeout=10, auth_timeout=10)
            channel = client.invoke_shell()
            channel.send("id\n")
            time.sleep(1.0)
            channel.send("exit\n")
        except paramiko.AuthenticationException:
            pass
    finally:
        client.close()
    events = stack.events("ssh-decoy-01", source_port=local_port, expect={"connection", "credential"})
    assert {"connection", "credential"} <= _types(events)
    cred = next(e for e in events if e["event_type"] == "credential")["observed"]["credential"]
    assert cred["username"] == "root"


def test_web_decoy_login_upload_and_scan_paths(stack):
    base = f"http://127.0.0.1:{stack.ports['web']}"

    def post(path: str, data: bytes, headers: dict[str, str]):
        req = urllib.request.Request(base + path, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=8) as res:
                return res.status, json.load(res)
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read() or b"{}")

    status, _ = post("/login", b"username=admin&password=pw-e2e-web", {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 401
    boundary = uuid.uuid4().hex
    payload = b"<?php system($_GET['c']); ?>"
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"shell.php\"\r\n"
        "Content-Type: application/x-php\r\n\r\n"
    ).encode() + payload + f"\r\n--{boundary}--\r\n".encode()
    status, answer = post("/upload", body, {"Content-Type": f"multipart/form-data; boundary={boundary}"})
    assert status in (200, 201, 202) and answer["status"] == "quarantined"
    try:
        urllib.request.urlopen(base + "/wp-admin/setup-config.php", timeout=8)
    except urllib.error.HTTPError as err:
        assert err.code == 404
    events = stack.events("web-decoy-01", expect={"credential", "artifact.quarantined", "web.request"})
    assert {"credential", "artifact.quarantined", "web.request"} <= _types(events)
    art = next(e for e in events if e["event_type"] == "artifact.quarantined")["observed"]["artifact"]
    assert art["sha256"] == hashlib.sha256(payload).hexdigest()
    assert (stack.quarantine / f"{art['artifact_id']}.bin").read_bytes() == payload


def _signed_post(stack: Stack, path: str, body: bytes, sensor_id: str, *, key: str | None = None,
                 timestamp: str | None = None, nonce: str | None = None, sign_body: bytes | None = None):
    ts = timestamp or str(int(time.time()))
    nc = nonce or uuid.uuid4().hex
    secret = key or SENSOR_KEYS[sensor_id]
    headers = {
        "Content-Type": "application/json",
        "X-Aegis-Key": secret,
        "X-Aegis-Sensor": sensor_id,
        "X-Aegis-Timestamp": ts,
        "X-Aegis-Nonce": nc,
        "X-Aegis-Signature": sign_payload(secret, ts, sign_body if sign_body is not None else body, nc),
    }
    req = urllib.request.Request(stack.base + path, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=8) as res:
            return res.status, json.load(res)
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


def test_suricata_eve_over_http_enforces_signature_replay_and_integrity(stack):
    """Real signed HTTP for the Suricata sidecar path (the Suricata binary itself needs Docker)."""
    eve = json.dumps({
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime()),
        "event_type": "alert", "src_ip": "203.0.113.77", "src_port": 51515,
        "dest_ip": "198.51.100.10", "dest_port": 2222, "proto": "TCP",
        "alert": {"signature": "E2E synthetic SSH scan", "signature_id": 9000001, "severity": 2, "category": "Attempted Recon"},
    }).encode()
    path = "/api/v1/integrations/suricata/eve"
    nonce = uuid.uuid4().hex
    status, answer = _signed_post(stack, path, eve, "suricata-01", nonce=nonce)
    assert status == 201 and answer["id"]
    status, answer = _signed_post(stack, path, eve, "suricata-01", nonce=nonce)
    assert (status, answer.get("error")) == (409, "sensor_replay_rejected"), "replaying a nonce must be refused"
    status, _ = _signed_post(stack, path, eve + b" ", "suricata-01", sign_body=eve)
    assert status == 401, "a body that does not match its signature must be refused"
    status, _ = _signed_post(stack, path, eve, "suricata-01", key="wrong-key-" + "x" * 30)
    assert status == 401
    status, _ = _signed_post(stack, path, eve, "suricata-01", timestamp=str(int(time.time()) - 86400))
    assert status == 401, "a stale timestamp must be refused"
    # unsigned request: refused when signatures are required
    unsigned = urllib.request.Request(
        stack.base + path, data=eve, method="POST",
        headers={"Content-Type": "application/json", "X-Aegis-Key": SENSOR_KEYS["suricata-01"], "X-Aegis-Sensor": "suricata-01"},
    )
    with pytest.raises(urllib.error.HTTPError) as unsigned_error:
        urllib.request.urlopen(unsigned, timeout=8)
    assert unsigned_error.value.code == 401
    stored = [e for e in stack.api("/api/v1/events?limit=500")["items"] if e["honeypot"] == "suricata-01"]
    assert len(stored) == 1 and stored[0]["observed"]["source_ip"] == "203.0.113.77"
    assert stored[0]["severity"] == "medium"


def test_every_sensor_stream_is_gap_free_and_the_evidence_chain_verifies(stack):
    """Cross-cutting: runs last (file order) and checks the whole run."""
    import sqlite3

    time.sleep(1.5)  # let in-flight closes land
    items = stack.api("/api/v1/events?limit=500")["items"]
    by_sensor: dict[str, list[dict]] = {}
    for item in items:
        by_sensor.setdefault(item["honeypot"], []).append(item)
    assert set(SENSOR_IDS) <= set(by_sensor), f"sensors without events: {set(SENSOR_IDS) - set(by_sensor)}"
    for sensor_id, events in ((k, v) for k, v in by_sensor.items() if k in SENSOR_IDS):
        seq = sorted(e["observed"]["sensor_sequence"]["sequence"] for e in events)
        assert seq == list(range(1, len(seq) + 1)), f"{sensor_id}: sequence gap {seq}"
        assert all(e["collector"]["normalization"]["lossy"] is False for e in events), sensor_id
    health = stack.api("/api/v1/sensors/health")
    assert health  # endpoint answers with real heartbeats/telemetry
    conn = sqlite3.connect(stack.db)
    try:
        chain = verify_chain(conn)
    finally:
        conn.close()
    assert chain.get("ok", chain.get("valid")) is True, chain
    for log in stack.tmp.glob("*.log"):
        text = log.read_text(errors="replace")
        assert "Traceback" not in text, f"{log.name} crashed:\n{text[-800:]}"
