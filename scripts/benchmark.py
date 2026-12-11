#!/usr/bin/env python3
"""Reproducible performance baseline for the AEGIS collector (roadmap AN-04).

Measures, against synthetic fixtures, the costs the console actually incurs:

  * store-level ingest latency + throughput at several event volumes (raw
    persistence: write lock, row insert, tamper-evident hash chain, periodic
    maintenance), and the on-disk footprint per event;
  * dashboard query latency at each volume (the analytics read path);
  * SQLite write contention: aggregate throughput and per-op tail latency as
    concurrent writers serialise on one database, with busy-timeout failures
    counted;
  * end-to-end HTTP ingest latency through the full pipeline (auth, clock
    validation, enrichment, threat context, store, detection, forwarding) —
    the cost the earlier store-only measure deliberately excluded.

It is read-only w.r.t. the repository: every run uses throwaway databases in a
temp directory. Latencies are wall-clock milliseconds; percentiles use the
"nearest-rank" method on the raw sample. Report p50/p95/p99 rather than a mean:
ingest tail latency is what a bursting sensor feels.

Usage:
    python scripts/benchmark.py                      # default volumes
    python scripts/benchmark.py --volumes 1000,10000 --http-volumes 500
    python scripts/benchmark.py --json out.json      # also write machine report

The defaults are sized to finish in a couple of minutes on a laptop-class CPU;
raise --volumes for a capacity study. Results depend on CPU, filesystem and
SQLite build, so record the environment block the tool prints.
"""

from __future__ import annotations

import argparse
import json
import platform
import sqlite3
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from aegis_nexus.model import normalize_event  # noqa: E402
from aegis_nexus.store import Store  # noqa: E402

_SERVICES = (("ssh", "tcp", 22), ("http", "tcp", 80), ("telnet", "tcp", 23))


def _event(i: int, *, now: float) -> dict:
    svc, proto, port = _SERVICES[i % len(_SERVICES)]
    # Spread timestamps across the last 6h so the 24h dashboard window counts
    # them; vary source IP so sessions and filters see realistic cardinality.
    ts = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(now - (i % 21600)))
    return normalize_event({
        "honeypot": f"{svc}-{i % 4 + 1}",
        "event_type": "command" if svc == "ssh" else "request",
        "severity": ("low", "medium", "high")[i % 3],
        "timestamp": ts,
        "observed": {
            "source_ip": f"203.0.113.{i % 254 + 1}",
            "service": svc, "protocol": proto, "destination_port": port,
            "command": "whoami; uname -a" if svc == "ssh" else None,
            "path": "/admin" if svc == "http" else None,
        },
    })


def _pct(samples_ms: list[float]) -> dict:
    if not samples_ms:
        return {}
    s = sorted(samples_ms)
    n = len(s)

    def rank(p: float) -> float:
        # nearest-rank
        k = max(1, int(round(p / 100.0 * n)))
        return s[min(k, n) - 1]

    return {
        "n": n,
        "p50_ms": round(rank(50), 4),
        "p95_ms": round(rank(95), 4),
        "p99_ms": round(rank(99), 4),
        "max_ms": round(s[-1], 4),
        "mean_ms": round(statistics.fmean(s), 4),
    }


def _fresh_store(tmp: Path, name: str) -> tuple[Store, Path]:
    db = tmp / name
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db) + suffix)
        if p.exists():
            p.unlink()
    return Store(str(db)), db


def _disk_bytes(db: Path) -> int:
    total = 0
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db) + suffix)
        if p.exists():
            total += p.stat().st_size
    return total


def bench_ingest(tmp: Path, volume: int, warmup: int) -> dict:
    store, db = _fresh_store(tmp, f"ingest_{volume}.db")
    now = time.time()
    events = [_event(i, now=now) for i in range(volume + warmup)]
    for e in events[:warmup]:
        store.ingest(e)
    samples: list[float] = []
    t0 = time.perf_counter()
    for e in events[warmup:]:
        s = time.perf_counter()
        store.ingest(e)
        samples.append((time.perf_counter() - s) * 1000.0)
    wall = time.perf_counter() - t0
    disk = _disk_bytes(db)
    return {
        "volume": volume,
        "latency": _pct(samples),
        "throughput_eps": round(volume / wall, 1) if wall else None,
        "wall_s": round(wall, 3),
        "disk_bytes": disk,
        "bytes_per_event": round(disk / volume, 1) if volume else None,
    }


def bench_dashboard(tmp: Path, volume: int, iters: int) -> dict:
    store, _ = _fresh_store(tmp, f"dash_{volume}.db")
    now = time.time()
    for i in range(volume):
        store.ingest(_event(i, now=now))
    store.dashboard(hours=24)  # warmup / cache
    samples: list[float] = []
    for _ in range(iters):
        s = time.perf_counter()
        store.dashboard(hours=24)
        samples.append((time.perf_counter() - s) * 1000.0)
    return {"volume": volume, "iters": iters, "latency": _pct(samples)}


def bench_contention(tmp: Path, threads: int, per_thread: int) -> dict:
    store, db = _fresh_store(tmp, f"contention_{threads}.db")
    now = time.time()
    results: list[list[float]] = [[] for _ in range(threads)]
    busy = [0] * threads
    barrier = threading.Barrier(threads)

    def worker(tid: int) -> None:
        base = tid * per_thread
        barrier.wait()
        for i in range(per_thread):
            e = _event(base + i, now=now)
            s = time.perf_counter()
            try:
                store.ingest(e)
            except sqlite3.OperationalError as exc:  # pragma: no cover - contention only
                if "locked" in str(exc) or "busy" in str(exc):
                    busy[tid] += 1
                    continue
                raise
            results[tid].append((time.perf_counter() - s) * 1000.0)

    workers = [threading.Thread(target=worker, args=(t,)) for t in range(threads)]
    t0 = time.perf_counter()
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    wall = time.perf_counter() - t0
    flat = [x for r in results for x in r]
    total_ops = sum(len(r) for r in results)
    return {
        "threads": threads,
        "per_thread": per_thread,
        "total_ops": total_ops,
        "busy_timeouts": sum(busy),
        "latency": _pct(flat),
        "throughput_eps": round(total_ops / wall, 1) if wall else None,
        "wall_s": round(wall, 3),
    }


def bench_http(tmp: Path, volume: int, warmup: int) -> dict:
    from aegis_nexus.app import create_app
    db = tmp / f"http_{volume}.db"
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db) + suffix)
        if p.exists():
            p.unlink()
    app = create_app({
        "TESTING": True,
        "DATABASE_PATH": str(db),
        "INGEST_API_KEY": "bench-sensor-secret",
        "REQUIRE_SENSOR_SIGNATURE": False,  # measures the store, not HMAC; the default is signed ingest
    })
    client = app.test_client()
    headers = {"X-Aegis-Key": "bench-sensor-secret"}
    now = time.time()

    def post(i: int) -> int:
        e = _event(i, now=now)
        payload = {
            "honeypot": e["honeypot"], "event_type": e["event_type"],
            "severity": e["severity"], "timestamp": e["timestamp"],
            "observed": e["observed"],
        }
        r = client.post("/api/v1/events", json=payload, headers=headers)
        return r.status_code

    created = 0
    status_counts: dict[int, int] = {}
    for i in range(warmup):
        post(i)
    samples: list[float] = []
    t0 = time.perf_counter()
    for i in range(warmup, warmup + volume):
        s = time.perf_counter()
        code = post(i)
        samples.append((time.perf_counter() - s) * 1000.0)
        status_counts[code] = status_counts.get(code, 0) + 1
        if code == 201:
            created += 1
    wall = time.perf_counter() - t0
    return {
        "volume": volume,
        "created": created,
        "status_counts": status_counts,
        "latency": _pct(samples),
        "throughput_eps": round(volume / wall, 1) if wall else None,
        "wall_s": round(wall, 3),
    }


def _environment() -> dict:
    return {
        "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
        "platform": platform.platform(),
        "processor": platform.processor() or platform.machine(),
    }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--volumes", default="1000,10000,50000")
    ap.add_argument("--http-volumes", default="500,2000")
    ap.add_argument("--dashboard-iters", type=int, default=30)
    ap.add_argument("--contention-threads", default="1,4,8")
    ap.add_argument("--contention-per-thread", type=int, default=2000)
    ap.add_argument("--warmup", type=int, default=100)
    ap.add_argument("--http-warmup", type=int, default=50)
    ap.add_argument("--json", default="")
    ap.add_argument("--skip-http", action="store_true")
    args = ap.parse_args(argv)

    volumes = [int(v) for v in args.volumes.split(",") if v]
    http_volumes = [int(v) for v in args.http_volumes.split(",") if v]
    threads = [int(v) for v in args.contention_threads.split(",") if v]

    report: dict = {"environment": _environment(), "ingest": [], "dashboard": [],
                    "contention": [], "http": []}

    with tempfile.TemporaryDirectory(prefix="aegis-bench-") as td:
        tmp = Path(td)
        print(f"# AEGIS performance baseline — {report['environment']}")
        print("\n## Store ingest (raw persistence incl. hash chain)")
        for v in volumes:
            r = bench_ingest(tmp, v, args.warmup)
            report["ingest"].append(r)
            lt = r["latency"]
            print(f"  n={v:>7}  p50={lt['p50_ms']:.3f}  p95={lt['p95_ms']:.3f}  "
                  f"p99={lt['p99_ms']:.3f}  max={lt['max_ms']:.2f}  "
                  f"{r['throughput_eps']:.0f} ev/s  {r['bytes_per_event']:.0f} B/ev")

        print("\n## Dashboard query (24h window)")
        for v in volumes:
            r = bench_dashboard(tmp, v, args.dashboard_iters)
            report["dashboard"].append(r)
            lt = r["latency"]
            print(f"  n={v:>7}  p50={lt['p50_ms']:.3f}  p95={lt['p95_ms']:.3f}  "
                  f"p99={lt['p99_ms']:.3f}  max={lt['max_ms']:.2f}  ({r['iters']} calls)")

        print("\n## SQLite write contention (concurrent writers, one DB)")
        for t in threads:
            r = bench_contention(tmp, t, args.contention_per_thread)
            report["contention"].append(r)
            lt = r["latency"]
            print(f"  threads={t:>2}  ops={r['total_ops']:>6}  "
                  f"p50={lt['p50_ms']:.3f}  p95={lt['p95_ms']:.3f}  p99={lt['p99_ms']:.3f}  "
                  f"{r['throughput_eps']:.0f} ev/s  busy_timeouts={r['busy_timeouts']}")

        if not args.skip_http:
            print("\n## HTTP ingest (full pipeline: auth+enrich+detect+forward)")
            for v in http_volumes:
                r = bench_http(tmp, v, args.http_warmup)
                report["http"].append(r)
                lt = r["latency"]
                print(f"  n={v:>7}  p50={lt['p50_ms']:.3f}  p95={lt['p95_ms']:.3f}  "
                      f"p99={lt['p99_ms']:.3f}  max={lt['max_ms']:.2f}  "
                      f"{r['throughput_eps']:.0f} ev/s  statuses={r['status_counts']}")

    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2, sort_keys=True))
        print(f"\nWrote machine report to {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
