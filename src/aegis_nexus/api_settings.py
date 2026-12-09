"""Credentials & configuration API: read-only, secret-free summary plus the settings the console may change live."""

from __future__ import annotations

from collections.abc import Callable

from flask import Blueprint, current_app, g, jsonify, request

from . import settings_store
from .enrichment import LocalGeoIPEnricher


def make_settings_blueprint(*, get_enricher: Callable, record_audit: Callable) -> Blueprint:
    bp = Blueprint("settings", __name__)

    def db() -> str:
        return str(current_app.config["DATABASE_PATH"])

    def lab_geo_state() -> dict:
        override = settings_store.get(db(), "lab_geo")
        env_value = str(current_app.config.get("LAB_GEO") or "")
        spec = override if isinstance(override, str) else env_value
        return {"spec": spec, "source": "console" if isinstance(override, str) else ("env" if env_value else "none"),
                "entries": len(LocalGeoIPEnricher.parse_lab_geo(spec))}

    def summary() -> dict:
        cfg = current_app.config
        named = cfg.get("OPERATOR_KEYS") or {}
        runtime = [
            ("database", str(cfg.get("DATABASE_PATH"))), ("backup_dir", str(cfg.get("BACKUP_DIR"))),
            ("backup_keep", cfg.get("BACKUP_KEEP")), ("retention_days", cfg.get("RETENTION_DAYS")),
            ("max_db_events", cfg.get("MAX_DB_EVENTS")), ("ingest_rate_limit", cfg.get("INGEST_RATE_LIMIT")),
            ("operator_rate_limit", cfg.get("OPERATOR_RATE_LIMIT")), ("lab_test_url", str(cfg.get("LAB_TEST_URL") or "")),
            ("geoip_city_db", str(cfg.get("GEOIP_CITY_DB") or "")), ("geoip_asn_db", str(cfg.get("GEOIP_ASN_DB") or "")),
            ("pcap_enabled", bool(cfg.get("PCAP_ENABLED"))),
        ]
        return {
            "access": {
                "identity": getattr(g, "operator_identity", None),
                "operator_key_configured": bool(cfg.get("OPERATOR_API_KEY")),
                "previous_key_still_valid": bool(cfg.get("OPERATOR_API_KEY_PREVIOUS")),
                "named_operator_keys": len(named),
                "sensor_key_configured": bool(cfg.get("INGEST_API_KEY") or cfg.get("SENSOR_KEYS")),
                "sensor_signature_required": bool(cfg.get("REQUIRE_SENSOR_SIGNATURE")),
            },
            "lab_geo": lab_geo_state(),
            "runtime": [{"id": key, "value": value} for key, value in runtime],
        }

    @bp.get("/api/v1/settings")
    def read_settings():
        return jsonify(summary())

    @bp.put("/api/v1/settings/lab-geo")
    def set_lab_geo():
        payload = request.get_json(silent=True)
        spec = payload.get("spec") if isinstance(payload, dict) else None
        if not isinstance(spec, str) or len(spec) > settings_store.MAX_SPEC_LENGTH:
            return jsonify({"error": "invalid_spec"}), 422
        parts = [p.strip() for p in spec.split(";") if p.strip()]
        invalid = [p[:80] for p in parts if not LocalGeoIPEnricher.parse_lab_geo(p)]
        if invalid:
            return jsonify({"error": "invalid_entries", "invalid": invalid[:10]}), 422
        settings_store.set_value(db(), "lab_geo", spec.strip())
        _apply(spec.strip())
        record_audit("settings.lab_geo", target_type="settings", detail={"entries": len(parts)})
        return jsonify(summary())

    @bp.delete("/api/v1/settings/lab-geo")
    def reset_lab_geo():
        settings_store.clear(db(), "lab_geo")
        _apply(str(current_app.config.get("LAB_GEO") or ""))
        record_audit("settings.lab_geo_reset", target_type="settings")
        return jsonify(summary())

    def _apply(spec: str) -> None:
        enricher = get_enricher()
        if hasattr(enricher, "lab_networks"):
            enricher.lab_networks = LocalGeoIPEnricher.parse_lab_geo(spec)

    return bp
