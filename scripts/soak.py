#!/usr/bin/env python3
"""Sustained-load soak with resource measurement (ROADMAP IN-22d).

Two modes, both on throwaway data (nothing under the repository is touched):

  http (default)  Starts the collector exactly like the production image
                  (gunicorn, 2 workers x 4 threads, signed sensor requests
                  required) and drives it with concurrent signed ingests plus
                  operator reads. A sampler reads /proc every 2 s for the whole
                  process tree: resident memory, open file descriptors,
                  threads and CPU seconds. Twice during the run a backup is
                  taken and verified (integrity + restore) UNDER LOAD. At the
                  end the evidence chain is verified and the number of stored
                  events must equal the number of HTTP 201 answers.

  pg              Concurrent ingest against the PostgreSQL storage contract
                  (needs ``psycopg`` and a DSN). That backend is not shipped as
                  a runtime store (ADR 0002); this checks the contract under
                  concurrency: no lost or duplicated events, latency tail.

Usage:
    python scripts/soak.py --duration 120 --clients 12 --json soak.json
    python scripts/soak.py --mode pg --dsn postgresql://user@127.0.0.1:5432/db

Exit code 0 only when every check passed; the report lists each check.
Absolute numbers depend on the host: use them for trends, not capacity claims.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from aegis_nexus.backup import backup_database, verify_restore  # noqa: E402
from aegis_nexus.event_chain import verify_chain  # noqa: E402
from aegis_nexus.security import sign_payload  # noqa: E402

SENSORS = ("ssh-decoy-01", "web-decoy-01", "smtp-decoy-01", "redis-decoy-01")
OPERATOR_KEY = "soak-operator-key-0123456789abcdef"


def pct(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, max(0, int(round(p / 100 * len(ordered) + 0.5)) - 1))]


def lat(values: list[float]) -> dict:
    return {"n": len(values), "p50_ms": round(pct(values, 50), 1), "p95_ms": round(pct(values, 95), 1),
            "p99_ms": round(pct(values, 99), 1), "max_ms": round(max(values), 1) if values else 0.0}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_event(sensor: str, n: int) -> dict:
    return {
        "id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "honeypot": sensor,
        "event_type": "command",
        "severity": "low",
        "observed": {
            "source_ip": f"203.0.113.{n % 250 + 1}", "service": "ssh", "protocol": "tcp",
            "destination_port": 22, "command": f"echo soak-{n % 97}",
        },
        "derived": {}, "enrichment": {}, "hypotheses": [],
    }


# --------------------------------------------------------------------------- /proc sampling

def proc_tree(root_pid: int) -> list[int]:
    children: dict[int, list[int]] = {}
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            try:
                with open(f"/proc/{entry}/stat") as f:
                    ppid = int(f.read().rsplit(")", 1)[1].split()[1])
                children.setdefault(ppid, []).append(int(entry))
            except (OSError, ValueError, IndexError):
                continue
    out, stack = [], [root_pid]
    while stack:
        pid = stack.pop()
        out.append(pid)
        stack.extend(children.get(pid, []))
    return out


def sample_tree(root_pid: int) -> dict:
    rss_kb = fds = threads = 0
    ticks = 0
    for pid in proc_tree(root_pid):
        try:
            with open(f"/proc/{pid}/status") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        rss_kb += int(line.split()[1])
                    elif line.startswith("Threads:"):
                        threads += int(line.split()[1])
            fds += len(os.listdir(f"/proc/{pid}/fd"))
            with open(f"/proc/{pid}/stat") as f:
                fields = f.read().rsplit(")", 1)[1].split()
                ticks += int(fields[11]) + int(fields[12])
        except (OSError, ValueError, IndexError):
            continue
    return {"t": time.time(), "rss_mb": rss_kb / 1024, "fds": fds, "threads": threads,
            "cpu_s": ticks / os.sysconf("SC_CLK_TCK")}


# --------------------------------------------------------------------------- http mode

def run_http(args: argparse.Namespace) -> dict:
    tmp = Path(tempfile.mkdtemp(prefix="aegis-soak-"))
    keys = {s: hashlib.sha256(s.encode()).hexdigest()[:40] for s in SENSORS}
    port = free_port()
    env = {
        **os.environ, "PYTHONPATH": str(ROOT / "src"),
        "AEGIS_DATABASE_PATH": str(tmp / "aegis.db"), "AEGIS_QUARANTINE_DIR": str(tmp / "q"),
        "AEGIS_BACKUP_DIR": str(tmp / "bk"), "AEGIS_PCAP_DIR": str(tmp / "pcap"),
        "AEGIS_OPERATOR_API_KEY": OPERATOR_KEY, "AEGIS_SENSOR_KEYS": json.dumps(keys),
        "AEGIS_REQUIRE_SENSOR_SIGNATURE": "true",
        "AEGIS_INGEST_RATE_LIMIT_PER_MINUTE": "1000000",  # measure capacity, not the limiter
        # Replay cache fails closed at this many live nonces per sensor (default 30000 per 300 s window,
        # i.e. ~100 signed events/s/sensor sustained). Raised so the soak measures the store, not that
        # documented ceiling; pass --nonce-cap 4096 to reproduce the former default the ceiling (HTTP 409 once it is full).
        "AEGIS_SENSOR_REPLAY_MAX_NONCES_PER_SENSOR": str(args.nonce_cap),
    }
    log = open(tmp / "gunicorn.log", "wb")
    # Same flags as the Dockerfile CMD (workers/threads/timeouts/recycling).
    server = subprocess.Popen(
        [sys.executable, "-m", "gunicorn", "--bind", f"127.0.0.1:{port}", "--workers", "2", "--threads", "4",
         "--timeout", "30", "--graceful-timeout", "10", "--keep-alive", "2", "--max-requests", str(args.max_requests),
         "--max-requests-jitter", str(args.max_requests // 10), "aegis_nexus.app:app"],
        env=env, stdout=log, stderr=subprocess.STDOUT,
    )
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            urllib.request.urlopen(base + "/health", timeout=1).read()
            break
        except OSError:
            time.sleep(0.2)
    else:
        server.kill()
        raise SystemExit("collector did not start; see " + str(tmp / "gunicorn.log"))

    stop = threading.Event()
    lock = threading.Lock()
    ingest_ms: list[float] = []
    read_ms: list[float] = []
    codes: dict[int, int] = {}
    transport_samples: list[str] = []
    created = [0]
    samples: list[dict] = []
    maintenance: list[dict] = []

    def count(code: int) -> None:
        with lock:
            codes[code] = codes.get(code, 0) + 1

    def post_event(n: int) -> None:
        sensor = SENSORS[n % len(SENSORS)]
        body = json.dumps(make_event(sensor, n), separators=(",", ":")).encode()
        ts, nonce = str(int(time.time())), uuid.uuid4().hex
        headers = {"Content-Type": "application/json", "X-Aegis-Key": keys[sensor], "X-Aegis-Sensor": sensor,
                   "X-Aegis-Timestamp": ts, "X-Aegis-Nonce": nonce,
                   "X-Aegis-Signature": sign_payload(keys[sensor], ts, body, nonce)}
        started = time.perf_counter()
        try:
            with urllib.request.urlopen(urllib.request.Request(base + "/api/v1/events", data=body, headers=headers,
                                                               method="POST"), timeout=30) as res:
                code = res.status
                res.read()
        except urllib.error.HTTPError as err:
            code = err.code
        except OSError as exc:
            code = 0
            with lock:
                transport_samples.append(f"ingest@{time.time() - t0:.1f}s {exc!r}"[:200])
        elapsed = (time.perf_counter() - started) * 1000
        with lock:
            ingest_ms.append(elapsed)
            if code == 201:
                created[0] += 1
        count(code)

    def read_op(n: int) -> None:
        path = ("/api/v1/dashboard?hours=24", "/api/v1/events?limit=50", "/api/v1/sensors/health")[n % 3]
        started = time.perf_counter()
        try:
            with urllib.request.urlopen(urllib.request.Request(base + path, headers={"X-Aegis-Operator-Key": OPERATOR_KEY}),
                                        timeout=30) as res:
                code = res.status
                res.read()
        except urllib.error.HTTPError as err:
            code = err.code
        except OSError as exc:
            code = 0
            with lock:
                transport_samples.append(f"read@{time.time() - t0:.1f}s {exc!r}"[:200])
        with lock:
            read_ms.append((time.perf_counter() - started) * 1000)
        count(code + 1000)  # reads counted apart (1200 = read OK)

    def client(idx: int) -> None:
        n = idx * 10_000_000
        while not stop.is_set():
            n += 1
            (read_op if n % 10 == 0 else post_event)(n)

    def sampler() -> None:
        while not stop.is_set():
            samples.append(sample_tree(server.pid))
            stop.wait(2.0)

    def maintainer() -> None:
        """Backup + integrity + restore rehearsal while the load is running."""
        for fraction in (1 / 3, 2 / 3):
            if stop.wait(args.duration * fraction - (time.time() - t0)):
                return
            started = time.perf_counter()
            entry: dict = {"at_s": round(time.time() - t0, 1)}
            try:
                backup = backup_database(tmp / "aegis.db", tmp / "bk", keep=3, name_prefix="soak")
                report = verify_restore(backup)
                entry.update(ok=bool(report.get("ok", report.get("restorable", True))), backup_bytes=backup.stat().st_size,
                             seconds=round(time.perf_counter() - started, 2), report_keys=sorted(report)[:6])
            except Exception as exc:  # noqa: BLE001 - reported, not hidden
                entry.update(ok=False, error=repr(exc))
            maintenance.append(entry)

    t0 = time.time()
    threads = [threading.Thread(target=client, args=(i,), daemon=True) for i in range(args.clients)]
    threads += [threading.Thread(target=sampler, daemon=True), threading.Thread(target=maintainer, daemon=True)]
    for t in threads:
        t.start()
    time.sleep(args.duration)
    stop.set()
    for t in threads:
        t.join(timeout=35)
    wall = time.time() - t0
    last = sample_tree(server.pid)
    server.terminate()
    try:
        server.wait(timeout=15)
    except subprocess.TimeoutExpired:
        server.kill()
    log.close()

    conn = sqlite3.connect(tmp / "aegis.db")
    try:
        stored = conn.execute("select count(*) from events").fetchone()[0]
        chain = verify_chain(conn)
        quick = conn.execute("pragma quick_check").fetchone()[0]
    finally:
        conn.close()
    server_errors = sum(n for code, n in codes.items() if 500 <= code < 600)
    transport_errors = codes.get(0, 0)
    ingest_codes = {c: n for c, n in codes.items() if c < 1000}
    quarter = max(1, len(samples) // 4)
    # The first quarter is warm-up (imports, SQLite page cache, thread pools): growth is judged
    # between the second and the last quarter, i.e. once the process is in steady state.
    first, tail = samples[quarter:2 * quarter], samples[-quarter:]
    rss_first = statistics.mean(s["rss_mb"] for s in first) if first else 0
    rss_last = statistics.mean(s["rss_mb"] for s in tail) if tail else 0
    log_text = (tmp / "gunicorn.log").read_text(errors="replace")
    checks = {
        "no_5xx_and_no_transport_errors": server_errors == 0 and transport_errors == 0,
        "every_ingest_answered_201": set(ingest_codes) <= {201},
        "stored_equals_http_201": stored == created[0],
        "hash_chain_ok": bool(chain.get("ok", chain.get("valid"))),
        "sqlite_quick_check": quick == "ok",
        "backup_restore_under_load": bool(maintenance) and all(m.get("ok") for m in maintenance),
        "no_worker_traceback": "Traceback" not in log_text,
        "fd_flat": (max(s["fds"] for s in samples) - min(s["fds"] for s in samples[quarter:] or samples)) <= 40,
        "rss_steady_state_growth_under_25pct": rss_last <= rss_first * 1.25 + 20,
    }
    return {
        "mode": "http", "max_requests": args.max_requests, "duration_s": round(wall, 1), "clients": args.clients,
        "environment": {"python": platform.python_version(), "cpus": os.cpu_count(), "platform": platform.platform()},
        "throughput": {"ingest_201_per_s": round(created[0] / wall, 1), "created": created[0], "stored": stored},
        "ingest_latency": lat(ingest_ms), "read_latency": lat(read_ms),
        "ingest_status_codes": ingest_codes, "transport_error_samples": transport_samples[:5], "read_ok": codes.get(1200, 0),
        "resources": {
            "rss_mb_second_quarter": round(rss_first, 1), "rss_mb_last_quarter": round(rss_last, 1),
            "rss_mb_max": round(max((s["rss_mb"] for s in samples), default=0), 1),
            "fds_min": min((s["fds"] for s in samples), default=0), "fds_max": max((s["fds"] for s in samples), default=0),
            "threads_max": max((s["threads"] for s in samples), default=0),
            "cpu_seconds": round(last["cpu_s"] - (samples[0]["cpu_s"] if samples else 0), 1),
            "samples": len(samples),
            "rss_mb_series_every_10s": [round(x["rss_mb"], 1) for x in samples[::5]],
        },
        "maintenance_under_load": maintenance, "chain": {k: chain[k] for k in chain if k in ("ok", "records_verified")},
        "checks": checks, "workdir": str(tmp),
    }


# --------------------------------------------------------------------------- pg mode

def run_pg(args: argparse.Namespace) -> dict:
    try:
        import psycopg  # noqa: F401
    except ImportError:
        raise SystemExit("psycopg is required for --mode pg (pip install 'psycopg[binary]')") from None
    from aegis_nexus.postgres_backend import PostgresBackend

    PostgresBackend(args.dsn).close()  # apply migrations once, before the workers start
    with psycopg.connect(args.dsn, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("select count(*) from events")
        before = cur.fetchone()[0]
    stop = threading.Event()
    lock = threading.Lock()
    millis: list[float] = []
    ok = [0]
    failures: list[str] = []
    ids: list[str] = []

    def worker(idx: int) -> None:
        # One backend (= one connection) per worker, like one per gunicorn worker.
        backend = PostgresBackend(args.dsn)
        n = idx * 1_000_000
        while not stop.is_set():
            n += 1
            event = make_event(SENSORS[n % len(SENSORS)], n)
            started = time.perf_counter()
            try:
                stored = backend.ingest(event)
            except Exception as exc:  # noqa: BLE001
                with lock:
                    failures.append(repr(exc)[:160])
                continue
            with lock:
                millis.append((time.perf_counter() - started) * 1000)
                ok[0] += 1
                ids.append(stored["id"])
        backend.close()

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(args.clients)]
    t0 = time.time()
    for t in threads:
        t.start()
    time.sleep(args.duration)
    stop.set()
    for t in threads:
        t.join(timeout=30)
    wall = time.time() - t0
    with psycopg.connect(args.dsn, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("select count(*), count(distinct id) from events")
        total, distinct = cur.fetchone()
    checks = {
        "no_ingest_errors": not failures,
        "stored_equals_acknowledged": total - before == ok[0],
        "no_duplicate_ids": total == distinct and len(set(ids)) == len(ids),
    }
    return {"mode": "pg", "duration_s": round(wall, 1), "clients": args.clients, "acknowledged": ok[0],
            "throughput_per_s": round(ok[0] / wall, 1), "ingest_latency": lat(millis),
            "failures_sample": failures[:3], "checks": checks}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--mode", choices=("http", "pg"), default="http")
    parser.add_argument("--duration", type=int, default=90, help="seconds of sustained load")
    parser.add_argument("--clients", type=int, default=12)
    parser.add_argument("--max-requests", type=int, default=2000,
                        help="gunicorn worker recycling (Dockerfile value 2000; 0 disables it)")
    parser.add_argument("--nonce-cap", type=int, default=100_000,
                        help="AEGIS_SENSOR_REPLAY_MAX_NONCES_PER_SENSOR (collector default 30000)")
    parser.add_argument("--dsn", default=os.environ.get("AEGIS_TEST_POSTGRES_DSN", ""))
    parser.add_argument("--json", help="write the report to this file")
    args = parser.parse_args()
    if args.mode == "pg" and not args.dsn:
        raise SystemExit("--dsn (or AEGIS_TEST_POSTGRES_DSN) is required for --mode pg")
    report = run_http(args) if args.mode == "http" else run_pg(args)
    text = json.dumps(report, indent=2, default=str)
    print(text)
    if args.json:
        Path(args.json).write_text(text + "\n", encoding="utf-8")
    failed = [name for name, passed in report["checks"].items() if not passed]
    if failed:
        print("SOAK FAIL: " + ", ".join(failed), file=sys.stderr)
        return 1
    print("SOAK OK", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
