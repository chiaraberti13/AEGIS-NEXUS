"""Credentials & configuration API: secret-free summary and live lab-geo editing."""
from aegis_nexus.app import create_app

OP = {"X-Aegis-Operator-Key": "o" * 40}


def _app(tmp_path):
    return create_app({"TESTING": True, "DATABASE_PATH": str(tmp_path / "d.db"), "BACKUP_DIR": str(tmp_path / "b"),
                       "INGEST_API_KEY": "sensor-secret", "OPERATOR_API_KEY": "o" * 40,
                       "QUARANTINE_DIR": str(tmp_path / "q"), "PCAP_DIR": str(tmp_path / "p")})


def test_summary_never_contains_secrets(tmp_path):
    body = _app(tmp_path).test_client().get("/api/v1/settings", headers=OP).get_data(as_text=True)
    assert "o" * 40 not in body and "sensor-secret" not in body
    assert '"operator_key_configured":true' in body.replace(" ", "")


def test_lab_geo_is_validated_applied_live_and_persisted(tmp_path):
    app = _app(tmp_path)
    c = app.test_client()
    bad = c.put("/api/v1/settings/lab-geo", headers=OP, json={"spec": "10.0.0.0/8=999,0,Nope"})
    assert bad.status_code == 422 and bad.get_json()["error"] == "invalid_entries"
    ok = c.put("/api/v1/settings/lab-geo", headers=OP, json={"spec": "10.0.0.0/8=45.46,9.19,Milano lab"})
    assert ok.status_code == 200 and ok.get_json()["lab_geo"] == {"spec": "10.0.0.0/8=45.46,9.19,Milano lab", "source": "console", "entries": 1}
    enricher = app.extensions["aegis_enricher"]
    assert enricher._lab_geo("10.1.2.3")["city"] == "Milano lab"  # applied without a restart
    # a fresh app on the same database picks the console setting up again (restart-safe)
    again = _app(tmp_path).test_client().get("/api/v1/settings", headers=OP).get_json()
    assert again["lab_geo"]["source"] == "console" and again["lab_geo"]["entries"] == 1
    reset = c.delete("/api/v1/settings/lab-geo", headers=OP).get_json()
    assert reset["lab_geo"]["source"] == "none" and enricher._lab_geo("10.1.2.3") is None
