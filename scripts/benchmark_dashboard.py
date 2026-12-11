"""Measure synthetic dashboard and ingestion traffic against a local Gunicorn instance."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from math import ceil
import os
from pathlib import Path
import secrets
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError
from urllib.request import ProxyHandler, Request, build_opener

from aegis_nexus.model import normalize_event
from aegis_nexus.store import Store


SAMPLE = {
    "honeypot": "benchmark",
    "event_type": "connection",
    "observed": {"source_ip": "192.0.2.1", "service": "ssh", "protocol": "tcp"},
}


def p95(samples: list[float]) -> float:
    return sorted(samples)[ceil(0.95 * len(samples)) - 1]


def measure(database: Path, mode: str, requests: int, clients: int) -> dict[str, float]:
    operator_key, sensor_key = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    env = {key: value for key, value in os.environ.items() if not key.startswith("AEGIS_")}
    env.pop("GUNICORN_CMD_ARGS", None)
    env.update(
        AEGIS_DATABASE_PATH=str(database),
        AEGIS_OPERATOR_API_KEY=operator_key,
        AEGIS_INGEST_API_KEY=sensor_key,
        AEGIS_REQUIRE_SENSOR_SIGNATURE="false",  # the benchmark posts plain JSON; the shipped default is signed
    )
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        base_url = f"http://127.0.0.1:{listener.getsockname()[1]}"
        fd = listener.fileno()
        server = subprocess.Popen(
            [sys.executable, "-m", "gunicorn", "--workers", "2", "--threads", "4",
             "--bind", f"fd://{fd}", "--log-level", "warning", "aegis_nexus.app:app"],
            env=env, pass_fds=(fd,),
        )
    try:
        def fetch(path: str, headers: dict[str, str] | None = None, body: bytes | None = None) -> int:
            # Avoid forwarding even local benchmark requests through a configured proxy.
            request = Request(base_url + path, data=body, headers=headers or {})
            with build_opener(ProxyHandler({})).open(request, timeout=15) as response:
                response.read()
                return response.status

        deadline = time.monotonic() + 10
        while True:
            try:
                if fetch("/health") == 200:
                    break
            except (URLError, TimeoutError) as error:
                if server.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("Benchmark server failed its health probe") from error
                time.sleep(0.05)

        dashboard_headers = {"X-Aegis-Operator-Key": operator_key}
        sensor_headers = {"X-Aegis-Key": sensor_key, "Content-Type": "application/json"}
        payload = json.dumps(SAMPLE).encode()

        def request(index: int) -> tuple[str, float]:
            write = mode == "write" or (mode == "mixed" and index % 2 == 0)
            start = time.perf_counter()
            if write:
                status = fetch("/api/v1/events", sensor_headers, payload)
            else:
                status = fetch("/api/v1/dashboard", dashboard_headers)
            if status != (201 if write else 200):
                raise RuntimeError(f"Unexpected benchmark response: {status}")
            return ("write" if write else "read"), (time.perf_counter() - start) * 1000

        if mode != "write":
            request(1)
        start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=clients) as pool:
            measurements = list(pool.map(request, range(requests)))
        result = {"req_s": requests / (time.perf_counter() - start)}
        for operation in ("read", "write"):
            samples = [duration for kind, duration in measurements if kind == operation]
            if samples:
                result[f"{operation}_p95_ms"] = p95(samples)
        result["sqlite_bytes"] = sum(
            path.stat().st_size for path in (database, database.with_name(database.name + "-wal"))
            if path.exists()
        )
        return result
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--volumes", type=int, nargs="+", default=[500, 5000])
    parser.add_argument("--requests", type=int, default=24)
    parser.add_argument("--clients", type=int, default=8)
    parser.add_argument("--repeats", type=int, default=2)
    args = parser.parse_args()
    if min(args.volumes) < 1 or not 2 <= args.requests <= 100 or args.clients < 1 or args.repeats < 1:
        parser.error("volumes, clients and repeats must be positive; requests must be between 2 and 100")

    with tempfile.TemporaryDirectory(prefix="aegis-benchmark-") as directory:
        root = Path(directory)
        for volume in args.volumes:
            source = root / "fixture.db"
            store = Store(str(source))
            for _ in range(volume):
                store.ingest(normalize_event(SAMPLE))
            store.maintain(force=True)
            for mode in ("read", "write", "mixed"):
                samples = []
                for _ in range(args.repeats):
                    with tempfile.TemporaryDirectory(dir=root) as run:
                        database = Path(run) / "aegis.db"
                        shutil.copyfile(source, database)
                        samples.append(measure(database, mode, args.requests, args.clients))
                result = {key: round(statistics.median(run[key] for run in samples), 2) for key in samples[0]}
                print(json.dumps({"volume": volume, "mode": mode, **result}), flush=True)
            source.unlink()


if __name__ == "__main__":
    main()
