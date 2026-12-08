"""Operator "Data & control" API: archive export/import, ingest start/stop and full reset.

Operator authentication is enforced by the app-level ``before_request`` trust boundary; sensors can never reach it.
Every action is written to the operator audit log (the audit log itself survives a reset on purpose).
"""
from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

from flask import Blueprint, current_app, jsonify, request, send_file

from . import data_admin
from .simulation import stream_exclusive

CONFIRM_IMPORT = {"RESTORE", "RIPRISTINA"}
CONFIRM_RESET = {"RESET", "AZZERA"}


def make_data_blueprint(*, store, quarantine_store, pcap_store, record_audit: Callable) -> Blueprint:
    bp = Blueprint("data_admin", __name__)

    def db_path() -> str:
        return str(current_app.config["DATABASE_PATH"])

    def evidence_dirs() -> tuple[Path | None, ...]:
        return (getattr(quarantine_store, "root", None), getattr(pcap_store, "directory", None))

    @bp.get("/api/v1/data/status")
    def status():
        backups = Path(str(current_app.config.get("BACKUP_DIR") or "./data/backups"))
        recent = []
        if backups.is_dir():
            for item in sorted(backups.glob("aegis-*.db"), key=lambda p: p.stat().st_mtime, reverse=True)[:5]:
                recent.append({"name": item.name, "size_bytes": item.stat().st_size})
        return jsonify({
            "ingest": {"paused": data_admin.ingest_paused(db_path())},
            "database": data_admin.database_summary(db_path()),
            "simulation": store.simulation_status(),
            "import_max_bytes": int(current_app.config.get("IMPORT_MAX_BYTES", 512 * 1024 * 1024)),
            "recent_backups": recent,
        })

    @bp.post("/api/v1/data/ingest")
    def set_ingest():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or not isinstance(payload.get("paused"), bool):
            return jsonify({"error": "paused_must_be_boolean"}), 400
        data_admin.set_ingest_paused(db_path(), payload["paused"])
        record_audit("data.ingest_paused" if payload["paused"] else "data.ingest_resumed", target_type="ingest")
        return jsonify({"ingest": {"paused": payload["paused"]}})

    @bp.get("/api/v1/data/export")
    def export():
        archive, digest = data_admin.export_archive(db_path())
        record_audit("data.export", target_type="archive", target_id=archive.name,
                     detail={"sha256": digest, "size_bytes": archive.stat().st_size})
        response = send_file(archive, mimetype="application/vnd.sqlite3", as_attachment=True,
                             download_name=archive.name, max_age=0)
        response.headers["X-Aegis-Archive-SHA256"] = digest
        response.headers["Cache-Control"] = "no-store"
        response.call_on_close(lambda: data_admin.safe_remove_tree(archive.parent))
        return response

    @bp.post("/api/v1/data/import")
    def import_archive():
        limit = int(current_app.config.get("IMPORT_MAX_BYTES", 512 * 1024 * 1024))
        request.max_content_length = limit
        declared = request.content_length
        if declared is not None and declared > limit:
            return jsonify({"error": "archive_too_large", "max_bytes": limit}), 413
        dry_run = request.args.get("dry_run") in {"1", "true", "yes"}
        if not dry_run and request.args.get("confirm", "").upper() not in CONFIRM_IMPORT:
            return jsonify({"error": "confirmation_required", "expected": sorted(CONFIRM_IMPORT)}), 400
        work = data_admin.staging_dir(db_path(), "aegis-import-")
        upload = work / "upload.db"
        try:
            total = 0
            fd = os.open(upload, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                while chunk := request.stream.read(1024 * 1024):
                    total += len(chunk)
                    if total > limit:
                        return jsonify({"error": "archive_too_large", "max_bytes": limit}), 413
                    handle.write(chunk)
            if total == 0:
                return jsonify({"error": "empty_body"}), 400
            report = data_admin.validate_archive(upload)
            if dry_run:
                record_audit("data.import_check", target_type="archive", detail={"ok": report["ok"], "size_bytes": total})
                return jsonify({"dry_run": True, "report": report}), (200 if report["ok"] else 422)
            if not report["ok"]:
                record_audit("data.import", target_type="archive", outcome="rejected",
                             detail={"error": report.get("error")})
                return jsonify({"error": report.get("error") or "invalid_archive", "report": report}), 422
            backups = str(current_app.config.get("BACKUP_DIR") or "./data/backups")
            try:
                with data_admin.ingest_suspended(db_path()), stream_exclusive(current_app):
                    result = data_admin.restore_archive(db_path(), upload, backups)
            except Exception as error:  # noqa: BLE001 - report a diagnosable cause instead of an opaque 500
                current_app.logger.exception("archive restore failed")
                record_audit("data.import", target_type="archive", outcome="error", detail={"error": type(error).__name__})
                return jsonify({"error": "restore_failed", "detail": f"{type(error).__name__}: {error}"[:300]}), 500
            record_audit("data.import", target_type="archive", detail=result)
            return jsonify({"restored": True, **result}), 200
        finally:
            data_admin.safe_remove_tree(work)

    @bp.post("/api/v1/data/reset")
    def reset():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or str(payload.get("confirm", "")).upper() not in CONFIRM_RESET:
            return jsonify({"error": "confirmation_required", "expected": sorted(CONFIRM_RESET)}), 400
        backups = Path(str(current_app.config.get("BACKUP_DIR") or "./data/backups"))
        safety = None
        if payload.get("backup_first", True):
            from .backup import backup_database
            safety = backup_database(Path(db_path()), backups / "pre-reset", keep=5, name_prefix="aegis-pre-reset").name
        data_admin.use_volume_tmp(db_path())
        try:
            with data_admin.ingest_suspended(db_path()), stream_exclusive(current_app):
                result = data_admin.reset_all(db_path(), evidence_dirs=evidence_dirs())
        except Exception as error:  # noqa: BLE001
            current_app.logger.exception("data reset failed")
            return jsonify({"error": "reset_failed", "detail": f"{type(error).__name__}: {error}"[:300]}), 500
        record_audit("data.reset", target_type="database", detail={**result, "safety_backup": safety})
        return jsonify({"reset": True, "safety_backup": safety, **result, "database": data_admin.database_summary(db_path())})

    @bp.errorhandler(Exception)
    def data_error(error):
        """Any failure under /api/v1/data returns a diagnosable JSON body (and a traceback in the log), never a bare 500."""
        from werkzeug.exceptions import HTTPException

        if isinstance(error, HTTPException):
            return error
        current_app.logger.exception("data endpoint failed: %s", request.path)
        return jsonify({"error": "data_operation_failed", "detail": f"{type(error).__name__}: {error}"[:300]}), 500

    return bp
