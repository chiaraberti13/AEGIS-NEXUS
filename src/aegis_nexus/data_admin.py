"""Operator data administration: archive export/import, ingest pause and full reset (SQLite backend).

* **Archive** = a consistent SQLite snapshot (online backup API) of the whole collector database: events, sessions,
  alerts, cases, IOC, audit log, hash chain. It may contain sensitive evidence: treat it like the live database.
* **Import** never trusts the uploaded file: it is size-capped, structurally validated (header, integrity_check,
  supported schema, no triggers/views, event hash chain) before anything is touched; the current database is backed up
  first, the swap uses the SQLite backup API, and the chain is re-verified afterwards.
* **Reset** wipes collected data (events, sessions, alerts, cases, IOC links, PCAP/quarantine files, counters, hash chain)
  but keeps the schema, the operator audit log, detection suppressions and the sensor replay ledger.
"""
from __future__ import annotations

import hashlib
import shutil
import sqlite3
import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .backup import backup_database, verify_restore

SQLITE_MAGIC = b"SQLite format 3\x00"
PAUSE_SUFFIX = ".ingestpaused"

# Child tables first (foreign keys), then parents. Audit log, suppressions, replay ledger and migrations are kept.
RESET_TABLES = (
    "alert_evidence", "alert_notes", "alert_tags", "alerts",
    "case_evidence", "case_history", "case_notes", "case_tags", "cases",
    "correlation_links", "pcap_evidence", "events", "sessions",
    "sensor_heartbeats", "collector_counters", "event_chain_head",
)


class DataAdminError(ValueError):
    """Operator-facing, machine-readable error code."""


# ── ingest pause ─────────────────────────────────────────────────────────────

def _flag(db_path: str | Path) -> Path:
    return Path(str(db_path) + PAUSE_SUFFIX)


def ingest_paused(db_path: str | Path) -> bool:
    return _flag(db_path).exists()


def set_ingest_paused(db_path: str | Path, paused: bool) -> None:
    flag = _flag(db_path)
    if paused:
        flag.write_text("paused\n")
    else:
        flag.unlink(missing_ok=True)


@contextmanager
def ingest_suspended(db_path: str | Path) -> Iterator[None]:
    """Reject sensor ingest for the duration of a destructive operation, then restore the previous state."""
    was_paused = ingest_paused(db_path)
    set_ingest_paused(db_path, True)
    try:
        yield
    finally:
        set_ingest_paused(db_path, was_paused)


# ── status ───────────────────────────────────────────────────────────────────

def database_summary(db_path: str | Path) -> dict[str, Any]:
    path = Path(db_path)
    summary: dict[str, Any] = {"size_bytes": path.stat().st_size if path.exists() else 0}
    conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        for key, table in (("events", "events"), ("sessions", "sessions"), ("alerts", "alerts"), ("cases", "cases")):
            summary[key] = int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])  # nosec B608 - constants
    finally:
        conn.close()
    return summary


# ── export ───────────────────────────────────────────────────────────────────

def use_volume_tmp(db_path: str | Path) -> Path:
    """Point SQLite's own temp files (index builds, integrity_check, migrations) at the data volume too."""
    base = Path(db_path).resolve().parent / ".staging"
    base.mkdir(parents=True, exist_ok=True)
    base.chmod(0o700)
    os.environ["SQLITE_TMPDIR"] = str(base)
    return base


def staging_dir(db_path: str | Path, prefix: str) -> Path:
    """Private work directory on the DATA volume (next to the database), not in /tmp.

    The container's /tmp is a tiny tmpfs (16 MB), far smaller than a real database, so staging a snapshot
    or an uploaded archive there fails with "database or disk is full" (HTTP 500).
    """
    base = use_volume_tmp(db_path)
    work = Path(tempfile.mkdtemp(prefix=prefix, dir=base))
    work.chmod(0o700)
    return work


def export_archive(db_path: str | Path) -> tuple[Path, str]:
    """Write a consistent snapshot to a private temp dir; returns (file, sha256). Caller deletes the directory."""
    work = staging_dir(db_path, "aegis-export-")
    try:
        archive = backup_database(Path(db_path), work, keep=365, name_prefix="aegis-archive")
        digest = hashlib.sha256()
        with archive.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise
    return archive, digest.hexdigest()


# ── import ───────────────────────────────────────────────────────────────────

def _normalise_sql(sql: str | None) -> str:
    return " ".join(str(sql or "").split())


_REFERENCE: dict[tuple[str, str], str] | None = None


def _reference_programmable_objects() -> dict[tuple[str, str], str]:
    """Triggers/views of a freshly migrated database: the only ones an archive may contain."""
    global _REFERENCE
    if _REFERENCE is None:
        from .migrations import apply_migrations  # lazy: migrations imports backup

        work = Path(tempfile.mkdtemp(prefix="aegis-schema-"))
        try:
            conn = sqlite3.connect(":memory:")
            try:
                apply_migrations(conn)
                _REFERENCE = {(r[0], r[1]): _normalise_sql(r[2]) for r in conn.execute(
                    "SELECT type,name,sql FROM sqlite_master WHERE type IN ('trigger','view')")}
            finally:
                conn.close()
        finally:
            shutil.rmtree(work, ignore_errors=True)
    return _REFERENCE


def validate_archive(path: Path) -> dict[str, Any]:
    """Untrusted-file validation. Never raises for a bad file: returns ``ok: False`` with an ``error`` code."""
    report: dict[str, Any] = {"ok": False, "size_bytes": path.stat().st_size if path.exists() else 0}
    try:
        with path.open("rb") as handle:
            if handle.read(16) != SQLITE_MAGIC:
                report["error"] = "not_a_sqlite_archive"
                return report
        conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
        try:
            conn.execute("PRAGMA trusted_schema=OFF")
            names = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            required = {"events", "sessions", "alerts", "cases", "schema_migrations", "operator_audit_log"}
            if not required <= names:
                report["error"] = "not_an_aegis_archive"
                report["missing_tables"] = sorted(required - names)
                return report
            active = {(row[0], row[1]): _normalise_sql(row[2]) for row in conn.execute(
                "SELECT type,name,sql FROM sqlite_master WHERE type IN ('trigger','view')")}
            reference = _reference_programmable_objects()
            if any(reference.get(key) != sql for key, sql in active.items()):
                report["error"] = "unexpected_triggers_or_views"  # only AEGIS' own (tamper-guard) objects are allowed
                return report
        finally:
            conn.close()
    except sqlite3.DatabaseError:
        report["error"] = "unreadable_archive"
        return report
    verdict = verify_restore(path, work_dir=path.parent)
    report.update({
        "events": verdict.get("events"),
        "schema_version": verdict.get("schema_version"),
        "integrity_ok": verdict.get("integrity_ok"),
        "chain_ok": verdict.get("chain_ok"),
        "chain_problems": verdict.get("chain_problems") or [],
        "ok": bool(verdict.get("ok")),
    })
    if not report["ok"]:
        report["error"] = verdict.get("error") or (
            "schema_not_supported" if not verdict.get("schema_supported") else
            "integrity_check_failed" if not verdict.get("integrity_ok") else "hash_chain_broken"
        )
    return report


def restore_archive(live_path: str | Path, archive: Path, backup_dir: str | Path) -> dict[str, Any]:
    """Replace the live database content with a validated archive. Backs up the current database first."""
    live = Path(live_path)
    report = validate_archive(archive)
    if not report["ok"]:
        raise DataAdminError(report.get("error") or "invalid_archive")
    safety = backup_database(live, Path(backup_dir) / "pre-restore", keep=5, name_prefix="aegis-pre-restore")
    source = sqlite3.connect(f"{archive.resolve().as_uri()}?mode=ro", uri=True)
    target = sqlite3.connect(live, timeout=30)
    try:
        source.backup(target)
        from .migrations import apply_migrations  # lazy: migrations imports backup

        apply_migrations(target)
        target.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        target.commit()
    finally:
        source.close()
        target.close()
    after = verify_restore(live, work_dir=use_volume_tmp(live))
    return {"restored_events": after.get("events"), "chain_ok": after.get("chain_ok"),
            "schema_version": after.get("schema_version"), "safety_backup": safety.name}


# ── reset ────────────────────────────────────────────────────────────────────

def _purge_files(directory: Path | None) -> int:
    """Delete regular files (never symlinks, dotfiles or sub-directories) of an app-managed evidence directory."""
    if directory is None or not directory.is_dir():
        return 0
    removed = 0
    for entry in directory.iterdir():
        if entry.name.startswith(".") or entry.is_symlink() or not entry.is_file():
            continue
        try:
            entry.unlink()
            removed += 1
        except OSError:
            continue
    return removed


def reset_all(live_path: str | Path, *, evidence_dirs: tuple[Path | None, ...] = ()) -> dict[str, Any]:
    """Erase collected data. Keeps schema, operator audit log, suppressions and the sensor replay ledger."""
    live = Path(live_path)
    deleted: dict[str, int] = {}
    conn = sqlite3.connect(live, timeout=30)
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA secure_delete=ON")
        conn.execute("BEGIN IMMEDIATE")
        for table in RESET_TABLES:
            deleted[table] = conn.execute(f"DELETE FROM {table}").rowcount  # nosec B608 - constant table names
        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()
    files = sum(_purge_files(directory) for directory in evidence_dirs)
    for suffix in (".simstate",):
        Path(str(live) + suffix).unlink(missing_ok=True)
    return {"deleted_rows": {k: v for k, v in deleted.items() if v}, "deleted_files": files}


def safe_remove_tree(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)


__all__ = [
    "DataAdminError", "database_summary", "export_archive", "ingest_paused", "ingest_suspended", "reset_all",
    "restore_archive", "safe_remove_tree", "set_ingest_paused", "validate_archive",
]
