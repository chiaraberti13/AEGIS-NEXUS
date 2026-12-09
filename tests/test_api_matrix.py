"""Per-method API matrix: authentication, role separation (operator vs sensor) and input robustness for EVERY
registered route, discovered dynamically so new endpoints are covered automatically. Synthetic data only."""
import csv
import re

import pytest

from aegis_nexus.app import create_app

OP = {"X-Aegis-Operator-Key": "o" * 40}
SENSOR = {"X-Aegis-Key": "sensor-secret"}
PUBLIC = {("GET", "/"), ("GET", "/health"), ("GET", "/api/v1/operator/status"), ("POST", "/api/v1/operator/setup"), ("GET", "/static/<path:filename>")}
SENSOR_ROUTES = {("POST", "/api/v1/events"), ("POST", "/api/v1/sensors/heartbeat"),
                ("POST", "/api/v1/integrations/suricata/eve"), ("POST", "/api/v1/quarantine")}


@pytest.fixture(scope="module")
def app(tmp_path_factory):
    return create_app({"TESTING": True, "DATABASE_PATH": str(tmp_path_factory.mktemp("m") / "m.db"),
                       "INGEST_API_KEY": "sensor-secret", "OPERATOR_API_KEY": "o" * 40})


def _routes(app):
    return sorted((m, r.rule) for r in app.url_map.iter_rules() for m in r.methods - {"HEAD", "OPTIONS"})


def _url(rule):
    return re.sub(r"<[^>]+>", "x-unknown", rule)


def test_every_route_method_has_expected_authentication_and_never_5xx(app, tmp_path):
    client = app.test_client()
    rows = []
    for method, rule in _routes(app):
        url = _url(rule)
        body = {"json": {}} if method in {"POST", "PATCH", "PUT"} else {}
        anon = client.open(url, method=method, **body).status_code
        sensor = client.open(url, method=method, headers=SENSOR, **body).status_code
        operator = client.open(url, method=method, headers=OP, **body).status_code
        garbage = client.open(url, method=method, headers=OP, data=b"\x00not-json{", content_type="application/json").status_code \
            if method in {"POST", "PATCH", "PUT"} else operator
        rows.append([method, rule, anon, sensor, operator, garbage])
        if (method, rule) in PUBLIC:
            assert anon < 500, (method, rule)
        elif (method, rule) in SENSOR_ROUTES:
            assert anon in (401, 403), (method, rule, anon)
            assert sensor < 500, (method, rule, sensor)  # sensor role: identity header may still be required
        else:
            assert anon in (401, 403), f"{method} {rule} reachable without credentials ({anon})"
            assert sensor in (401, 403), f"{method} {rule} must reject sensor keys ({sensor})"
        for label, code in (("operator", operator), ("garbage", garbage)):
            assert code < 500, f"{method} {rule} -> {code} with {label} input"
    out = tmp_path / "api-matrix.csv"
    with out.open("w", newline="") as handle:
        csv.writer(handle).writerows([["method", "route", "anonymous", "sensor_key", "operator", "garbage_body"], *rows])
    assert len(rows) >= 70
