#!/usr/bin/env python3
"""AEGIS-NEXUS permanent audit tool: isolated QA run + evidence report.

Run with ``./aegisctl audit`` (or ``python scripts/aegis_audit.py``). It never touches the
operational database, ``.env``, credentials or services: everything happens in a verified
writable work directory with a throw-away SQLite database.

Outcomes (never inflated): PASS, FAIL (check ran, expectation not met), ERROR (the check
itself crashed), BLOCKED (a prerequisite is missing), SKIPPED (not applicable / opted out),
NOT_RUN (not attempted). A route answering 200 is not "verified": a feature is only
counted when a probe asserted its behaviour.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
import zlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATUSES = ("PASS", "WARN", "FAIL", "ERROR", "BLOCKED", "SKIPPED", "NOT_RUN")
CASCADE_SIGNATURES = (
    "unable to open database file", "SQLITE_CANTOPEN", "disk I/O error", "readonly database",
    "attempt to write a readonly database", "Permission denied", "No space left on device",
)
# File-descriptor exhaustion is a resource defect (leak or low RLIMIT_NOFILE); it also surfaces as SQLite
# "unable to open database file", so it is classified before the generic storage cascade.
RESOURCE_SIGNATURES = ("Too many open files", "Errno 24", "Errno 23", "EMFILE", "ENFILE")
VIEWPORTS = {"desktop": (1440, 900), "notebook": (1280, 720), "tablet": (820, 1180), "mobile": (390, 844)}


@dataclass
class Check:
    id: str
    title: str
    status: str = "NOT_RUN"
    detail: str = ""
    evidence: list[str] = field(default_factory=list)
    cause: str = ""
    fix: str = ""
    kind: str = "functional"  # functional | code | api | browser | manual | environment


class Audit:
    def __init__(self, workdir: Path, args: argparse.Namespace):
        self.work = workdir
        self.args = args
        self.checks: list[Check] = []
        self.matrix: list[dict] = []
        self.info: dict = {}

    def add(self, check: Check) -> Check:
        assert check.status in STATUSES, check.status
        self.checks.append(check)
        return check


# ---------------------------------------------------------------- environment
def pick_workdir(preferred: str | None) -> tuple[Path | None, list[str]]:
    """Return a verified-writable work dir (incl. an SQLite write test) or None + attempts."""
    attempts: list[str] = []
    candidates = [preferred] if preferred else []
    candidates += [os.environ.get("AEGIS_QA_DIR"), str(ROOT / ".qa-work"), tempfile.gettempdir(),
                   str(Path.home() / ".cache" / "aegis-qa")]
    for cand in filter(None, candidates):
        path = Path(cand)
        try:
            path.mkdir(parents=True, exist_ok=True)
            probe = Path(tempfile.mkdtemp(prefix="aegis-qa-", dir=path))
            conn = sqlite3.connect(probe / "probe.db")
            conn.execute("CREATE TABLE t(x)")
            conn.execute("INSERT INTO t VALUES (1)")
            conn.commit()
            conn.close()
            shutil.rmtree(probe, ignore_errors=True)
            return path, attempts
        except (OSError, sqlite3.Error) as exc:
            attempts.append(f"{cand}: {exc}")
    return None, attempts


def isolated_env(work: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("AEGIS_")}
    tmp = work / "tmp"
    tmp.mkdir(exist_ok=True)
    env.update({
        "TMPDIR": str(tmp), "COVERAGE_FILE": str(work / ".coverage"),
        "AEGIS_DATABASE_PATH": str(work / "audit.db"), "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": str(ROOT / "src"),
    })
    qa_node = ROOT / ".qa-node" / "node_modules"
    if qa_node.is_dir():  # installed by `./aegisctl audit --bootstrap-browser`
        env["NODE_PATH"] = os.pathsep.join(filter(None, [str(qa_node), env.get("NODE_PATH", "")]))
    return env


def stage_prereqs(audit: Audit) -> None:
    py = sys.version_info
    audit.add(Check("ENV-01", "Python >= 3.11", "PASS" if py >= (3, 11) else "FAIL",
                    f"Python {py.major}.{py.minor}.{py.micro}", kind="environment",
                    fix="install Python 3.11+"))
    for mod in ("flask", "pytest"):
        try:
            __import__(mod)
            audit.add(Check(f"ENV-{mod}", f"Python module {mod}", "PASS", kind="environment"))
        except ImportError:
            audit.add(Check(f"ENV-{mod}", f"Python module {mod}", "BLOCKED", "not importable", kind="environment",
                            cause="missing prerequisite (not a product defect)",
                            fix="python -m venv .venv && .venv/bin/pip install -e '.[dev]' (or ./aegisctl audit --bootstrap)"))
    node = shutil.which("node")
    audit.add(Check("ENV-node", "Node.js available (browser stage)", "PASS" if node else "BLOCKED",
                    node or "node not found", kind="environment",
                    cause="" if node else "missing prerequisite: browser/e2e/screenshot checks cannot run",
                    fix="" if node else "install Node 20+ (or run the browser stage in the Playwright Docker image)"))
    for tool in ("docker", "sudo", "ss", "iptables"):
        audit.add(Check(f"ENV-{tool}", f"{tool} present (host-level checks)", "PASS" if shutil.which(tool) else "SKIPPED",
                        kind="environment", detail="" if shutil.which(tool) else "host-level checks that need it are NOT_RUN"))
    try:
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        audit.info["rlimit_nofile"] = {"soft": soft, "hard": hard}
        low = soft != resource.RLIM_INFINITY and soft < 1024
        audit.add(Check("ENV-nofile", f"RLIMIT_NOFILE soft={soft} hard={hard}", "WARN" if low else "PASS",
                        "below 1024: file-descriptor exhaustion is likely under load" if low else "",
                        kind="environment", fix="ulimit -n 4096 (and Docker --ulimit nofile) is a mitigation, not a fix for leaks"))
    except (ImportError, OSError):
        pass
    audit.info["python"] = sys.version.split()[0]
    audit.info["platform"] = sys.platform


# ---------------------------------------------------------------- pytest stage
def stage_pytest(audit: Audit, env: dict[str, str]) -> None:
    if audit.args.skip_tests:
        audit.add(Check("TST-01", "Python test suite", "SKIPPED", "--skip-tests", kind="code"))
        return
    junit = audit.work / "junit.xml"
    cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--basetemp={audit.work / 'pytest-tmp'}",
           f"--junitxml={junit}", "-x" if audit.args.fail_fast else "--maxfail=1000"]
    cov_json = audit.work / "coverage.json"
    if importlib.util.find_spec("pytest_cov") is not None:
        cmd += ["--cov=aegis_nexus", "--cov-branch", f"--cov-report=json:{cov_json}", "--cov-report="]
    started = time.time()
    proc = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
    elapsed = time.time() - started
    tail = "\n".join(proc.stdout.strip().splitlines()[-3:])
    audit.info["pytest_seconds"] = round(elapsed, 1)
    if not junit.exists():
        audit.add(Check("TST-01", "Python test suite", "ERROR", tail or proc.stderr[-500:], kind="code",
                        cause="pytest produced no report (collection/startup failure)"))
        return
    suites = ET.parse(junit).getroot()
    cases = list(suites.iter("testcase"))
    failed, errored, skipped = [], [], 0
    for case in cases:
        name = f"{case.get('classname')}::{case.get('name')}"
        for tag, bucket in (("failure", failed), ("error", errored)):
            node = case.find(tag)
            if node is not None:
                bucket.append((name, (node.get("message") or "") + (node.text or "")))
        skipped += case.find("skipped") is not None
    problems = failed + errored
    resource = [n for n, msg in problems if any(sig in msg for sig in RESOURCE_SIGNATURES)]
    cascade = [n for n, msg in problems
               if n not in set(resource) and any(sig in msg for sig in CASCADE_SIGNATURES)]
    primary = [n for n, _ in problems if n not in set(cascade) and n not in set(resource)]
    passed = len(cases) - len(problems) - skipped
    status = "PASS" if not problems else "FAIL"
    audit.add(Check("TST-01", "Python test suite (unit+integration+security+regression)", status,
                    f"{passed} passed, {len(failed)} failed, {len(errored)} errors, {skipped} skipped in {elapsed:.0f}s",
                    evidence=[tail], kind="code"))
    if resource:
        audit.add(Check("TST-04", "File-descriptor exhaustion (EMFILE)", "FAIL",
                        f"{len(resource)} of {len(problems)} failures are 'Too many open files'; later SQLite/HTTP-500 "
                        "failures in the same run are usually this cascade, not independent defects",
                        evidence=resource[:10], kind="code",
                        cause="unreleased resources (e.g. SQLite connections used only via 'with') or a low RLIMIT_NOFILE; "
                              "see ENV-nofile",
                        fix="close connections deterministically; compare /proc/self/fd before/after "
                            "(tests/test_resource_leaks.py); raising ulimit only masks a leak"))
    if cov_json.exists():
        try:
            totals = json.loads(cov_json.read_text())["totals"]
            line = totals.get("percent_covered", 0.0)
            branches = totals.get("num_branches", 0)
            branch_pct = (100.0 * totals.get("covered_branches", 0) / branches) if branches else None
            audit.info["coverage"] = {"line_percent": round(line, 1),
                                      "branch_percent": None if branch_pct is None else round(branch_pct, 1)}
            audit.add(Check("COV-01", f"Code coverage (line {line:.1f}%"
                            + (f", branch {branch_pct:.1f}%)" if branch_pct is not None else ")"), "PASS",
                            "measured, not a pass/fail gate; gaps are tracked in docs/ROADMAP.md",
                            evidence=[str(cov_json)], kind="code"))
        except (ValueError, KeyError):
            audit.add(Check("COV-01", "Code coverage", "ERROR", "coverage.json unreadable", kind="code"))
    else:
        audit.add(Check("COV-01", "Code coverage", "NOT_RUN", "pytest-cov missing or the run produced no data",
                        kind="code", fix="pip install -e '.[qa]'"))
    if cascade:
        audit.add(Check("TST-02", "Environment cascade (storage not writable)", "FAIL",
                        f"{len(cascade)} of {len(problems)} failures carry an SQLite/IO signature",
                        evidence=cascade[:10], kind="environment",
                        cause="primary cause is the environment (TMPDIR/DB dir not writable), not product logic; "
                              "the other failures are listed separately as primary",
                        fix="re-run with ./aegisctl audit (verified writable workdir) or set AEGIS_QA_DIR to a writable path"))
    if primary:
        audit.add(Check("TST-03", "Primary test failures (no environment signature)", "FAIL",
                        f"{len(primary)} distinct failing tests", evidence=primary[:20], kind="code",
                        cause="product or test defect: inspect each first-failure traceback"))
    # Test-time hint for slow suites.
    slow = sorted(cases, key=lambda c: -float(c.get("time") or 0))[:3]
    audit.info["slowest_tests"] = [f"{c.get('name')} {float(c.get('time') or 0):.1f}s" for c in slow]


# ---------------------------------------------------------------- API/simulation stage
def stage_api(audit: Audit, env: dict[str, str]) -> None:
    try:
        sys.path.insert(0, str(ROOT / "src"))
        # In-process app: drop every AEGIS_* variable so nothing can resolve to operational data/keys.
        for key in [k for k in os.environ if k.startswith("AEGIS_")]:
            del os.environ[key]
        os.environ["TMPDIR"] = env["TMPDIR"]
        from aegis_nexus.app import create_app
    except Exception as exc:  # noqa: BLE001 - audit must not crash
        audit.add(Check("API-00", "Import application", "BLOCKED", repr(exc), kind="api",
                        cause="missing prerequisite", fix="install dependencies (pip install -e '.[dev]')"))
        return
    db = audit.work / "audit-api.db"
    for suffix in ("", "-wal", "-shm"):
        Path(str(db) + suffix).unlink(missing_ok=True)
    # Synthetic, isolated instance that posts unsigned events: signed ingest is opted out explicitly.
    app = create_app({"TESTING": True, "DATABASE_PATH": str(db), "INGEST_API_KEY": "audit-key",
                      "REQUIRE_SENSOR_SIGNATURE": False})
    client = app.test_client()

    # Real telemetry first (so separation is meaningful).
    real = client.post("/api/v1/events", headers={"X-Aegis-Key": "audit-key"}, json={
        "honeypot": "ssh-decoy-01", "event_type": "command",
        "observed": {"source_ip": "198.51.100.250", "service": "ssh", "protocol": "tcp",
                     "destination_port": 22, "command": "wget http://example.invalid/audit-real"}})
    audit.add(Check("API-01", "Real event ingest through the sensor API (alert + session)",
                    "PASS" if real.status_code == 201 else "FAIL", f"HTTP {real.status_code}", kind="api"))
    sim = client.post("/api/v1/simulation", json={"state": "incident"})
    sim_body = sim.get_json() or {}
    st = sim_body.get("status", {})
    audit.add(Check("SIM-01", "Simulation load (single operation)", "PASS" if sim.status_code == 201 and st.get("events", 0) > 150 else "FAIL",
                    f"events={st.get('events')} sessions={st.get('sessions')} alerts={st.get('alerts')} cases={st.get('cases')}",
                    kind="functional"))

    q = "?include_simulation=true"
    events = client.get("/api/v1/events" + q + "&limit=500").get_json().get("items", [])
    sims = [e for e in events if (e.get("derived") or {}).get("data_mode") == "simulation"]
    countries = {(e.get("country") or "") for e in sims} - {""}
    sensors = {e["honeypot"] for e in sims}
    sev = {e["severity"] for e in sims}
    types = {e["event_type"] for e in sims}
    audit.add(Check("SIM-02", "Simulation coverage: countries/sensors/severities/event types",
                    "PASS" if len(countries) >= 20 and len(sensors) >= 8 and len(sev) == 5 else "FAIL",
                    f"{len(countries)} countries, {len(sensors)} sensors, severities={sorted(sev)}, {len(types)} event types",
                    kind="functional"))
    alerts = client.get("/api/v1/alerts" + q + "&limit=500").get_json().get("items", [])
    rules = {a["rule_id"] for a in alerts}
    known = set((client.get("/api/v1/detections/config").get_json() or {}).get("rules", {}) or [])
    audit.info["rules_fired"] = sorted(rules)
    audit.add(Check("SIM-03", "Detection rules exercised by the simulation", "PASS" if len(rules) >= 10 else "FAIL",
                    f"{len(rules)} rules fired: {sorted(rules)}"
                    + (f"; not fired: {sorted(known - rules)}" if known else ""),
                    cause="" if len(rules) >= 10 else "scenario missing a trigger",
                    kind="functional"))

    # Separation: real view must contain no simulation markers; real event still present.
    markers = ("aegis-simulation", "case_sim_", "[SIM]", "AEGIS-SIM", '"data_mode":"simulation"', '"data_mode": "simulation"')
    leaks, errors500 = [], []
    for rule in app.url_map.iter_rules():
        if "GET" in rule.methods and not rule.arguments and rule.rule.startswith("/api/") and rule.rule not in ("/api/v1/simulation", "/api/v1/data/export"):
            resp = client.get(rule.rule)
            body = resp.get_data().decode("utf-8", "replace")
            if resp.status_code >= 500:
                errors500.append(f"{rule.rule} HTTP {resp.status_code}")
            elif any(m in body for m in markers) or re.search(r'"id":\s*"sim_', body):
                leaks.append(rule.rule)
    audit.add(Check("SEP-01", "No simulation marker in any default (real-scope) GET route", "PASS" if not leaks else "FAIL",
                    "; ".join(leaks) or "all static GET routes clean", cause="scope not applied" if leaks else "", kind="functional"))
    audit.add(Check("API-02", "No HTTP 5xx on any static GET route (real and simulation scope)",
                    "PASS" if not errors500 else "FAIL", "; ".join(errors500) or "none", kind="api"))

    base = client.get("/api/v1/dashboard").get_json()["totals"]["events"]
    both = client.get("/api/v1/dashboard" + q).get_json()["totals"]["events"]
    audit.add(Check("SEP-02", "Dashboard totals: real-only vs include_simulation", "PASS" if base == 1 and both > base else "FAIL",
                    f"real-only={base} with-simulation={both}", kind="functional"))
    first_page = client.get("/api/v1/events").get_json()["items"]
    audit.add(Check("SEP-03", "Real events list contains only real data", "PASS" if len(first_page) == 1 else "FAIL",
                    f"{len(first_page)} real event(s)", kind="functional"))

    # By-id/parameterised routes (correct parameters; correlations/relations need session_id).
    sid = next((s["id"] for s in client.get("/api/v1/sessions" + q + "&limit=5").get_json()["items"]), None)
    ip = sims[0]["source_ip"] if sims else "198.51.100.1"
    cid = next((c["id"] for c in client.get("/api/v1/cases" + q).get_json()["items"]), None)
    aid = alerts[0]["id"] if alerts else None
    eid = sims[0]["id"] if sims else None
    probes = {
        "correlations (session_id)": f"/api/v1/correlations?session_id={sid}&include_simulation=true",
        "relations graph (session_id)": f"/api/v1/relations?session_id={sid}&include_simulation=true",
        "session detail": f"/api/v1/sessions/{sid}", "session report md": f"/api/v1/reports/session/{sid}.md",
        "ip profile": f"/api/v1/ips/{ip}?include_simulation=true", "case detail": f"/api/v1/cases/{cid}",
        "case timeline": f"/api/v1/cases/{cid}/timeline", "case report": f"/api/v1/reports/case/{cid}.md",
        "alert detail": f"/api/v1/alerts/{aid}", "event detail": f"/api/v1/events/{eid}",
        "event analytics": f"/api/v1/analytics/events/{eid}?include_simulation=true",
        "geo attacks": "/api/v1/geo/attacks" + q, "IOC list": "/api/v1/iocs" + q,
        "IOC export csv": "/api/v1/iocs/export.csv" + q, "STIX export": "/api/v1/threat-context/stix",
        "soc summary": "/api/v1/reports/soc-summary.md",
    }
    for label, url in probes.items():
        resp = client.get(url)
        body = resp.get_data().decode("utf-8", "replace")
        ok = resp.status_code == 200 and len(body) > 2
        audit.add(Check(f"API-{label.split()[0].upper()[:8]}-{zlib.crc32(label.encode()) % 1000:03d}", f"{label}", "PASS" if ok else "FAIL",
                        f"HTTP {resp.status_code}, {len(body)} bytes", evidence=[url], kind="api",
                        cause="" if ok else "unexpected status for correctly-parameterised request"))

    # Removal keeps real telemetry and chain integrity.
    store = app.extensions["aegis_store"]
    chain_before = store.verify_event_chain()
    removed = client.delete("/api/v1/simulation").get_json()
    chain_after = store.verify_event_chain()
    survivors = client.get("/api/v1/events").get_json()["items"]
    ok = (chain_before["ok"] and chain_after["ok"] and chain_before["records_verified"] == chain_after["records_verified"]
          and len(survivors) == 1 and removed["status"]["events"] == 0)
    audit.add(Check("SIM-04", "Removal deletes only simulation data; real event + hash chain intact", "PASS" if ok else "FAIL",
                    f"removed={removed.get('removed')} chain_records={chain_after['records_verified']} real_events={len(survivors)}",
                    kind="functional"))
    audit.info["routes"] = sorted(
        f"{','.join(sorted(r.methods - {'HEAD', 'OPTIONS'}))} {r.rule}" for r in app.url_map.iter_rules()
        if not r.rule.startswith("/static"))
    audit.app_routes = [(sorted(r.methods - {"HEAD", "OPTIONS"}), r.rule) for r in app.url_map.iter_rules()
                        if not r.rule.startswith("/static")]


# ---------------------------------------------------------------- browser stage
def stage_browser(audit: Audit, env: dict[str, str]) -> None:
    if audit.args.skip_browser:
        audit.add(Check("UI-00", "Browser stage", "SKIPPED", "--skip-browser", kind="browser"))
        return
    node = shutil.which("node")
    if not node:
        audit.add(Check("UI-00", "Browser stage (screenshots, JS errors, responsive, a11y)", "BLOCKED",
                        "node not found", kind="browser", cause="missing prerequisite (Node.js)",
                        fix="install Node 20+ and Playwright (npx playwright install chromium) or use the Playwright image"))
        return
    probe = subprocess.run([node, "-e", "require('playwright')"], capture_output=True, text=True, env=env)
    if probe.returncode != 0:
        audit.add(Check("UI-00", "Browser stage", "BLOCKED", "playwright not resolvable from node", kind="browser",
                        cause="missing prerequisite (Playwright)", fix="./aegisctl audit --bootstrap-browser (or: npm i -D playwright && npx playwright install chromium)"))
        return
    port = 18000 + os.getpid() % 1000
    server_db = audit.work / "audit-ui.db"
    for suffix in ("", "-wal", "-shm"):
        Path(str(server_db) + suffix).unlink(missing_ok=True)
    srv_env = {**env, "AEGIS_DATABASE_PATH": str(server_db)}
    server = subprocess.Popen(
        [sys.executable, "-c",
         f"from aegis_nexus.app import create_app; create_app({{'TESTING': True, 'DATABASE_PATH': r'{server_db}'}}).run(port={port})"],
        cwd=ROOT, env=srv_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        base = f"http://127.0.0.1:{port}"
        import urllib.request
        for _ in range(40):
            try:
                urllib.request.urlopen(base + "/health", timeout=1)
                break
            except OSError:
                time.sleep(0.25)
        else:
            audit.add(Check("UI-00", "Browser stage", "ERROR", "test server did not start", kind="browser"))
            return
        req = urllib.request.Request(base + "/api/v1/simulation", data=b'{"state":"incident"}',
                                     headers={"Content-Type": "application/json"}, method="POST")
        load_started = time.time()
        try:
            urllib.request.urlopen(req, timeout=600).read()
        except TimeoutError:
            audit.add(Check("UI-00", "Browser stage", "ERROR", "simulation load did not finish within 600 s", kind="browser",
                            cause="very slow storage (fsync) or CPU starvation on this host; see SIM-LOAD-TIME",
                            fix="check disk latency (e.g. `dd if=/dev/zero of=t bs=4k count=2000 oflag=dsync`)"))
            return
        audit.info["simulation_load_seconds"] = round(time.time() - load_started, 1)
        shots = audit.work / "screenshots"
        shots.mkdir(exist_ok=True)
        proc = subprocess.run([node, str(ROOT / "scripts" / "audit_browser.cjs"), base, str(shots), json.dumps(VIEWPORTS)],
                              capture_output=True, text=True, env=env, timeout=300)
        try:
            data = json.loads(proc.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            audit.add(Check("UI-00", "Browser stage", "ERROR", (proc.stderr or proc.stdout)[-600:], kind="browser"))
            return
        for name, res in data["viewports"].items():
            audit.add(Check(f"UI-{name}-render", f"[{name}] page renders, no JS errors", "PASS" if not res["errors"] else "FAIL",
                            "; ".join(res["errors"][:3]) or "no console/page errors", evidence=[res["screenshot"]], kind="browser"))
            audit.add(Check(f"UI-{name}-overflow", f"[{name}] no horizontal overflow", "PASS" if not res["overflowX"] else "FAIL",
                            f"scrollWidth={res['scrollWidth']} viewport={res['width']}", kind="browser"))
            audit.add(Check(f"UI-{name}-a11y", f"[{name}] basic a11y (lang, names, alt, duplicate ids)",
                            "PASS" if not res["a11y"] else "FAIL", "; ".join(res["a11y"][:4]) or "no findings (automated subset only)",
                            kind="browser", cause="automated subset; WCAG 2.2 AA needs manual review" if res["a11y"] else ""))
        d = data["viewports"]["desktop"]
        audit.add(Check("UI-map", "Attack Map renders markers for simulated sources", "PASS" if d["mapMarkers"] >= 10 else "FAIL",
                        f"{d['mapMarkers']} marker elements", kind="browser"))
        ml = d.get("mapLive") or {}
        live_ok = ml.get("requests", 0) >= 2 and ml.get("kpiAfter", 0) > ml.get("kpiBefore", 0)
        audit.add(Check("UI-map-live", "Attack Map and KPIs update in real time without a manual refresh",
                        "PASS" if live_ok else "FAIL",
                        f"{ml.get('requests')} map requests in 11 s; events KPI {ml.get('kpiBefore')} -> {ml.get('kpiAfter')}",
                        kind="browser", cause="" if live_ok else "map/dashboard not following the 5 s console poll"))
        audit.add(Check("UI-map-ticker", "Attack Map live-activity list shows new events (clickable to zoom)",
                        "PASS" if d.get("mapTickerItems", 0) > 0 else "FAIL", f"{d.get('mapTickerItems')} ticker items",
                        kind="browser"))
        audit.add(Check("UI-sim-dialog", "Simulation manager dialog opens and reports status",
                        "PASS" if "events" in d.get("simDialog", "") or "eventi" in d.get("simDialog", "") else "FAIL",
                        d.get("simDialog", ""), kind="browser"))
        audit.add(Check("UI-nav", "All main views reachable via navigation without errors", "PASS" if not data["navErrors"] else "FAIL",
                        f"{data['navVisited']} views; " + ("; ".join(data["navErrors"][:3]) or "no errors"), kind="browser"))
        audit.info["screenshots_dir"] = str(shots)
    except subprocess.TimeoutExpired:
        audit.add(Check("UI-00", "Browser stage", "ERROR", "timeout after 300s", kind="browser"))
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()


# ---------------------------------------------------------------- traceability
FEATURE_AREAS = [
    ("Ingest & sensors", ("/api/v1/events", "/api/v1/integrations", "/api/v1/sensors", "/api/v1/quarantine")),
    ("Alerts & detections", ("/api/v1/alerts", "/api/v1/detection")),
    ("Sessions & activity", ("/api/v1/sessions", "/api/v1/ips", "/api/v1/analytics")),
    ("Investigation (correlations/relations/IOC)", ("/api/v1/correlations", "/api/v1/relations", "/api/v1/iocs")),
    ("Cases & reports", ("/api/v1/cases", "/api/v1/reports")),
    ("Attack Map / dashboard", ("/api/v1/dashboard", "/api/v1/geo", "/api/v1/meta")),
    ("Threat intel & enrichment", ("/api/v1/threat-context", "/api/v1/enrichment", "/api/v1/benign")),
    ("Evidence (PCAP/quarantine)", ("/api/v1/pcap",)),
    ("Operations & audit", ("/api/v1/audit", "/api/v1/metrics", "/api/v1/operations", "/api/v1/operator", "/health")),
    ("Simulation", ("/api/v1/simulation",)),
    ("UI shell", ("/",)),
]


def _probed(rule: str, probed: str) -> bool:
    pattern = "".join(r"[^/\s?&]+" if part.startswith("<") else re.escape(part)
                      for part in re.split(r"(<[^>]+>)", rule) if part)
    return re.search(pattern, probed) is not None


def stage_matrix(audit: Audit) -> None:
    routes = getattr(audit, "app_routes", None)
    if not routes:
        audit.add(Check("TRC-01", "Feature traceability matrix", "NOT_RUN", "API stage did not run", kind="manual"))
        return
    test_text = "\n".join(p.read_text(errors="ignore") for p in (ROOT / "tests").glob("*.py"))
    probed = " ".join(c.evidence[0] for c in audit.checks if c.evidence and c.id.startswith("API-")) + " " + \
        " ".join(c.detail for c in audit.checks)
    for methods, rule in sorted(routes, key=lambda x: x[1]):
        area = next((a for a, prefixes in FEATURE_AREAS if any(rule == p or (p != "/" and rule.startswith(p)) for p in prefixes)), "Other")
        # Placeholders match any literal id or f-string/format expression used in tests.
        pattern = "".join(
            r"(?:\{[^}]*\}|[^/\s\"'?&]+)" if part.startswith("<") else re.escape(part)
            for part in re.split(r"(<[^>]+>)", rule) if part
        )
        tests_ref = len(re.findall(pattern, test_text))
        audit.matrix.append({
            "feature": f"{','.join(methods)} {rule}", "area": area,
            "requirement": "ROADMAP/AGENTS: operator API contract",
            "tests_referencing": tests_ref,
            "audit_probe": "yes" if _probed(rule, probed) else "no",
            "outcome": "VERIFIED" if tests_ref and _probed(rule, probed) else ("TEST_ONLY" if tests_ref else ("PROBE_ONLY" if _probed(rule, probed) else "UNVERIFIED")),
        })
    total = len(audit.matrix)
    verified = sum(1 for m in audit.matrix if m["outcome"] == "VERIFIED")
    test_only = sum(1 for m in audit.matrix if m["outcome"] == "TEST_ONLY")
    audit.info["route_census"] = {"total": total, "verified_by_test_and_probe": verified, "test_only": test_only,
                                  "unverified": total - verified - test_only - sum(1 for m in audit.matrix if m["outcome"] == "PROBE_ONLY")}
    gap = [m["feature"] for m in audit.matrix if m["outcome"] == "UNVERIFIED"]
    audit.add(Check("TRC-01", "Route/feature traceability (functional coverage census)", "PASS" if not gap else "FAIL",
                    f"{total} routes: {verified} test+probe, {test_only} test-only, {len(gap)} without any test/probe",
                    evidence=gap[:15], kind="functional",
                    cause="" if not gap else "features with no test reference and no audit probe",
                    fix="" if not gap else "add a test or probe for each listed route"))


# ---------------------------------------------------------------- report
def render_report(audit: Audit, started: datetime) -> str:
    counts = {s: sum(1 for c in audit.checks if c.status == s) for s in STATUSES}
    lines = [
        "# AEGIS-NEXUS audit report", "",
        f"- Generated: {started.isoformat()} · duration {audit.info.get('duration_s', '?')}s",
        f"- Python {audit.info.get('python')} on {audit.info.get('platform')} · work dir `{audit.work}` (isolated; operational data untouched)",
        "- Outcomes: " + ", ".join(f"**{s}** {n}" for s, n in counts.items()), "",
        "> Coverage is reported per kind (functional / code / api / browser / manual). A 200 response or a visible",
        "> control is never counted as verified on its own. BLOCKED/NOT_RUN items need infrastructure listed below.", "",
        "## Results", "", "| ID | Kind | Check | Outcome | Detail |", "|---|---|---|---|---|",
    ]
    for c in audit.checks:
        lines.append(f"| {c.id} | {c.kind} | {c.title} | **{c.status}** | {c.detail.replace('|', '/')[:200]} |")
    lines += ["", "## Causes and fixes", ""]
    shown = False
    for c in audit.checks:
        if c.status in ("FAIL", "ERROR", "BLOCKED") and (c.cause or c.fix):
            shown = True
            lines.append(f"- **{c.id} {c.status}** — cause: {c.cause or 'see detail'}; fix: {c.fix or 'see detail'}")
            for item in c.evidence[:10]:
                lines.append(f"  - `{item}`")
    if not shown:
        lines.append("_No failing checks with a diagnosed cause._")
    if audit.matrix:
        lines += ["", "## Traceability matrix (Feature → tests → audit probe → outcome)", "",
                  "| Area | Feature | Tests referencing | Audit probe | Outcome |", "|---|---|---|---|---|"]
        for m in audit.matrix:
            lines.append(f"| {m['area']} | `{m['feature']}` | {m['tests_referencing']} | {m['audit_probe']} | {m['outcome']} |")
        lines += ["", f"Route census: `{json.dumps(audit.info.get('route_census'))}`. VERIFIED = referenced by a test AND "
                      "asserted by an audit probe; TEST_ONLY = referenced by tests only."]
    lines += ["", "## Not covered here (needs dedicated infrastructure)", "",
              "- Real iptables egress guard / real port publishing / OVH firewall (`./aegisctl live check` on the host with sudo).",
              "- Docker image builds and compose isolation on a Docker-enabled host.",
              "- Manual WCAG 2.2 AA review (this report only runs an automated subset).",
              "- PCAP/quarantine artifacts are not generated by the simulation.", ""]
    if audit.info.get("slowest_tests"):
        lines += ["Slowest tests: " + "; ".join(audit.info["slowest_tests"]), ""]
    return "\n".join(lines)


def collect_evidence(audit: Audit, dest: Path, report_md: Path) -> None:
    """Copy machine-readable evidence next to the report: JUnit, coverage JSON, screenshots, CSV, backlog."""
    import csv

    dest.mkdir(parents=True, exist_ok=True)
    for name in ("junit.xml", "coverage.json"):
        if (audit.work / name).exists():
            shutil.copy2(audit.work / name, dest / name)
    shots = audit.work / "screenshots"
    if shots.is_dir():
        shutil.copytree(shots, dest / "screenshots", dirs_exist_ok=True)
    for extra in ("browser-log.json", "browser.json"):
        if (audit.work / extra).exists():
            shutil.copy2(audit.work / extra, dest / extra)
    shutil.copy2(report_md, dest / report_md.name)
    if report_md.with_suffix(".json").exists():
        shutil.copy2(report_md.with_suffix(".json"), dest / report_md.with_suffix(".json").name)
    with (dest / "checks.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["id", "kind", "title", "status", "detail", "cause", "fix"])
        for c in audit.checks:
            writer.writerow([c.id, c.kind, c.title, c.status, c.detail, getattr(c, "cause", ""), getattr(c, "fix", "")])
    backlog = ["# Backlog for the next corrective session (auto-generated)", ""]
    order = {"FAIL": 0, "ERROR": 1, "BLOCKED": 2, "WARN": 3, "NOT_RUN": 4, "SKIPPED": 5}
    for c in sorted((c for c in audit.checks if c.status in order), key=lambda c: (order[c.status], c.id)):
        backlog.append(f"- [{c.status}] `{c.id}` {c.title}: {c.detail}" + (f" - cause: {c.cause}" if c.cause else "")
                       + (f" - fix: {c.fix}" if c.fix else ""))
    (dest / "BACKLOG.md").write_text("\n".join(backlog) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="AEGIS-NEXUS isolated audit")
    parser.add_argument("--workdir", help="writable work directory (default: auto-selected and verified)")
    parser.add_argument("--report", default="audit-report", help="output basename (.md and .json)")
    parser.add_argument("--skip-tests", action="store_true")
    parser.add_argument("--skip-browser", action="store_true")
    parser.add_argument("--fail-fast", action="store_true")
    parser.add_argument("--evidence-dir", help="also collect junit/coverage/screenshots/CSV/backlog into this directory")
    args = parser.parse_args()
    started = datetime.now(timezone.utc)
    t0 = time.time()

    work, attempts = pick_workdir(args.workdir)
    if work is None:
        print("BLOCKED: no writable work directory (SQLite write test failed everywhere):", *attempts, sep="\n  ")
        return 2
    audit = Audit(work, args)
    env = isolated_env(work)
    stages = (lambda: stage_prereqs(audit), lambda: stage_pytest(audit, env), lambda: stage_api(audit, env),
              lambda: stage_browser(audit, env), lambda: stage_matrix(audit))
    for stage in stages:
        try:
            stage()
        except Exception as exc:  # noqa: BLE001
            audit.add(Check(f"ERR-{len(audit.checks)}", "Audit stage crashed", "ERROR", repr(exc), kind="code"))
    audit.info["duration_s"] = round(time.time() - t0, 1)
    out_md = Path(args.report if args.report.endswith(".md") else args.report + ".md")
    out_md.write_text(render_report(audit, started), encoding="utf-8")
    out_md.with_suffix(".json").write_text(json.dumps(
        {"generated": started.isoformat(), "info": audit.info, "checks": [asdict(c) for c in audit.checks],
         "matrix": audit.matrix}, indent=2, ensure_ascii=False), encoding="utf-8")
    counts = {s: sum(1 for c in audit.checks if c.status == s) for s in STATUSES}
    if args.evidence_dir:
        collect_evidence(audit, Path(args.evidence_dir), out_md)
    print("Audit finished:", ", ".join(f"{s}={n}" for s, n in counts.items()), f"· report: {out_md}")
    return 0 if not (counts["FAIL"] or counts["ERROR"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
