"""Versioned, forward-only schema migrations for the shared AEGIS SQLite database.

Every component that owns tables in the collector database (events/sessions/cases,
alerts, correlation links, PCAP evidence) shares one file, so the schema has one
version number: SQLite's ``PRAGMA user_version``. Each migration runs in its own
``BEGIN IMMEDIATE`` transaction together with the version bump and a ledger row
in ``schema_migrations``; a failing migration rolls back completely and leaves the
previous version in place. A database written by a newer release is refused rather
than silently modified, because there are no down-migrations.
"""

from __future__ import annotations

import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .backup import backup_database


class SchemaVersionError(RuntimeError):
    pass


class MigrationBackupError(RuntimeError):
    pass


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    apply: Callable[[sqlite3.Connection], None]


def enable_wal(conn: sqlite3.Connection, timeout_seconds: float = 5.0) -> None:
    """Switch to WAL, retrying while another process converts a brand-new file.

    Changing the journal mode can return SQLITE_BUSY without invoking the busy
    handler, which made concurrent first starts (several Gunicorn workers) fail
    with "database is locked". Once a file is in WAL mode the pragma is a no-op.
    """
    deadline = time.monotonic() + max(0.1, timeout_seconds)
    while True:
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            break
        except sqlite3.OperationalError as exc:
            message = str(exc).lower()
            if ("locked" not in message and "busy" not in message) or time.monotonic() >= deadline:
                raise
            time.sleep(0.05)
    # synchronous=NORMAL is the recommended companion to WAL: it keeps the
    # database integrity guarantee (no corruption on an application crash or a
    # power loss) but drops the per-commit fsync that FULL (SQLite's default)
    # performs, which dominates ingest latency. The only relaxation is that a
    # power loss or OS crash may lose the most recently committed
    # transaction(s) not yet checkpointed; each AEGIS write (event row + its
    # hash-chain head update) commits atomically, so a lost tail transaction
    # removes a whole event, never a half-chained one, and the chain stays
    # valid. Dropping the newest telemetry on hard power loss is an acceptable,
    # already-modelled form of evidence loss for a honeypot collector. It is a
    # per-connection pragma, so it is set on every connection here.
    conn.execute("PRAGMA synchronous=NORMAL")


def _execute_statements(conn: sqlite3.Connection, script: str) -> None:
    # executescript() would COMMIT the surrounding migration transaction, so the
    # trusted, project-owned DDL below is executed one statement at a time.
    for statement in script.split(";"):
        if statement.strip():
            conn.execute(statement)


def _column_names(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


_CORE_TABLES = """
    CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY, source_ip TEXT NOT NULL, honeypot TEXT NOT NULL,
        service TEXT NOT NULL, protocol TEXT NOT NULL DEFAULT 'unknown',
        destination_port INTEGER NOT NULL DEFAULT 0,
        started_at TEXT NOT NULL, last_seen TEXT NOT NULL,
        event_count INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS events (
        id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, received_at TEXT NOT NULL, honeypot TEXT NOT NULL,
        event_type TEXT NOT NULL, severity TEXT NOT NULL, source_ip TEXT,
        session_id TEXT NOT NULL, protocol TEXT, service TEXT, destination_port INTEGER,
        country TEXT, asn TEXT, latitude REAL, longitude REAL,
        observed TEXT NOT NULL, enrichment TEXT NOT NULL, derived TEXT NOT NULL,
        hypotheses TEXT NOT NULL, collector TEXT NOT NULL DEFAULT '{}', schema_version TEXT NOT NULL,
        collector_received_at TEXT NOT NULL,
        FOREIGN KEY(session_id) REFERENCES sessions(id)
    );
    CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC);
    CREATE INDEX IF NOT EXISTS idx_events_page ON events(timestamp DESC, id DESC);
    CREATE INDEX IF NOT EXISTS idx_events_source ON events(source_ip, timestamp DESC);
    CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id, timestamp ASC);

    CREATE TABLE IF NOT EXISTS cases (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        status TEXT NOT NULL,
        severity TEXT NOT NULL,
        summary TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        closed_at TEXT
    );
    CREATE TABLE IF NOT EXISTS case_tags (
        case_id TEXT NOT NULL,
        tag TEXT NOT NULL,
        PRIMARY KEY(case_id, tag),
        FOREIGN KEY(case_id) REFERENCES cases(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS case_evidence (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id TEXT NOT NULL,
        evidence_type TEXT NOT NULL,
        evidence_id TEXT NOT NULL,
        added_at TEXT NOT NULL,
        UNIQUE(case_id, evidence_type, evidence_id),
        FOREIGN KEY(case_id) REFERENCES cases(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS case_notes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id TEXT NOT NULL,
        body TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY(case_id) REFERENCES cases(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS case_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        action TEXT NOT NULL,
        detail TEXT NOT NULL,
        FOREIGN KEY(case_id) REFERENCES cases(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_cases_updated ON cases(updated_at DESC);
    CREATE INDEX IF NOT EXISTS idx_case_evidence_case ON case_evidence(case_id, added_at);
    CREATE INDEX IF NOT EXISTS idx_case_history_case ON case_history(case_id, timestamp)
"""

_ALERT_TABLES = """
    CREATE TABLE IF NOT EXISTS alerts (
        id TEXT PRIMARY KEY,
        schema_version TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        rule_version TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL,
        confidence INTEGER NOT NULL,
        source_ip TEXT,
        session_id TEXT,
        status TEXT NOT NULL DEFAULT 'new',
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        occurrence_count INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS alert_evidence (
        alert_id TEXT NOT NULL,
        evidence_type TEXT NOT NULL,
        evidence_id TEXT NOT NULL,
        added_at TEXT NOT NULL,
        PRIMARY KEY(alert_id,evidence_type,evidence_id),
        FOREIGN KEY(alert_id) REFERENCES alerts(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS alert_tags (
        alert_id TEXT NOT NULL,
        tag TEXT NOT NULL,
        PRIMARY KEY(alert_id,tag),
        FOREIGN KEY(alert_id) REFERENCES alerts(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS alert_notes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_id TEXT NOT NULL,
        body TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY(alert_id) REFERENCES alerts(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_alerts_queue ON alerts(status,severity,last_seen DESC);
    CREATE INDEX IF NOT EXISTS idx_alerts_rule_source ON alerts(rule_id,source_ip,status,last_seen DESC)
"""

_CORRELATION_TABLES = """
    CREATE TABLE IF NOT EXISTS correlation_links (
        id TEXT PRIMARY KEY,
        source_session_id TEXT NOT NULL,
        related_session_id TEXT NOT NULL,
        schema_version TEXT NOT NULL,
        method TEXT NOT NULL,
        score REAL NOT NULL,
        strength TEXT NOT NULL,
        evidence_basis TEXT NOT NULL,
        first_seen TEXT,
        last_seen TEXT,
        updated_at TEXT NOT NULL,
        UNIQUE(source_session_id, related_session_id, method)
    );
    CREATE INDEX IF NOT EXISTS idx_correlation_links_source
    ON correlation_links(source_session_id, score DESC, last_seen DESC)
"""

_PCAP_TABLES = """
    CREATE TABLE IF NOT EXISTS pcap_evidence (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        format TEXT NOT NULL,
        storage_name TEXT NOT NULL UNIQUE,
        capture_provider TEXT,
        FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_pcap_evidence_session
    ON pcap_evidence(session_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_pcap_evidence_created
    ON pcap_evidence(created_at ASC)
"""


def _baseline(conn: sqlite3.Connection) -> None:
    """Adopt unversioned databases: create missing tables and apply legacy column upgrades.

    Every statement is idempotent, so this is safe on an empty file and on any
    database written before schema versioning existed.
    """
    _execute_statements(conn, _CORE_TABLES)

    event_columns = _column_names(conn, "events")
    if "received_at" not in event_columns:
        conn.execute("ALTER TABLE events ADD COLUMN received_at TEXT")
        conn.execute("UPDATE events SET received_at=timestamp WHERE received_at IS NULL")
        event_columns.add("received_at")
    if "collector_received_at" not in event_columns:
        conn.execute("ALTER TABLE events ADD COLUMN collector_received_at TEXT")
        conn.execute(
            "UPDATE events SET collector_received_at=COALESCE(received_at, timestamp) "
            "WHERE collector_received_at IS NULL"
        )
    if "collector" not in event_columns:
        conn.execute("ALTER TABLE events ADD COLUMN collector TEXT NOT NULL DEFAULT '{}'")
    conn.execute(
        "UPDATE events SET received_at=collector_received_at "
        "WHERE received_at IS NULL AND collector_received_at IS NOT NULL"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_events_received "
        "ON events(collector_received_at ASC, id ASC)"
    )

    session_columns = _column_names(conn, "sessions")
    if "protocol" not in session_columns:
        conn.execute("ALTER TABLE sessions ADD COLUMN protocol TEXT NOT NULL DEFAULT 'unknown'")
    if "destination_port" not in session_columns:
        conn.execute("ALTER TABLE sessions ADD COLUMN destination_port INTEGER NOT NULL DEFAULT 0")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_sessions_lookup_v2 "
        "ON sessions(source_ip, honeypot, service, protocol, destination_port, last_seen)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_sessions_page "
        "ON sessions(last_seen DESC, id DESC)"
    )

    _execute_statements(conn, _ALERT_TABLES)
    _execute_statements(conn, _CORRELATION_TABLES)
    _execute_statements(conn, _PCAP_TABLES)


def _detection_suppressions(conn: sqlite3.Connection) -> None:
    _execute_statements(
        conn,
        """
        CREATE TABLE IF NOT EXISTS detection_suppressions (
            id TEXT PRIMARY KEY,
            rule_id TEXT NOT NULL,
            source_ip TEXT,
            owner TEXT NOT NULL,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_detection_suppressions_match
        ON detection_suppressions(rule_id, source_ip, expires_at);

        CREATE TABLE IF NOT EXISTS detection_suppression_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            suppression_id TEXT NOT NULL,
            action TEXT NOT NULL,
            actor TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            detail TEXT NOT NULL DEFAULT '{}'
        );
        CREATE INDEX IF NOT EXISTS idx_detection_suppression_audit
        ON detection_suppression_audit(suppression_id, timestamp DESC, id DESC)
        """,
    )


def _sensor_heartbeats(conn: sqlite3.Connection) -> None:
    _execute_statements(
        conn,
        """
        CREATE TABLE IF NOT EXISTS sensor_heartbeats (
            sensor_id TEXT PRIMARY KEY,
            sensor_timestamp TEXT,
            collector_received_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'healthy'
        );
        CREATE INDEX IF NOT EXISTS idx_sensor_heartbeats_received
        ON sensor_heartbeats(collector_received_at DESC)
        """,
    )


def _sensor_replay_nonces(conn: sqlite3.Connection) -> None:
    _execute_statements(
        conn,
        """
        CREATE TABLE IF NOT EXISTS sensor_replay_nonces (
            sensor_id TEXT NOT NULL,
            nonce TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            PRIMARY KEY(sensor_id, nonce)
        );
        CREATE INDEX IF NOT EXISTS idx_sensor_replay_nonces_expiry
        ON sensor_replay_nonces(expires_at)
        """,
    )


def _sensor_sequences(conn: sqlite3.Connection) -> None:
    _execute_statements(
        conn,
        """
        CREATE TABLE IF NOT EXISTS sensor_sequence_streams (
            sensor_id TEXT NOT NULL,
            stream_id TEXT NOT NULL,
            first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            received_count INTEGER NOT NULL DEFAULT 0,
            duplicate_count INTEGER NOT NULL DEFAULT 0,
            max_received_sequence INTEGER NOT NULL DEFAULT 0,
            max_reported_sequence INTEGER NOT NULL DEFAULT 0,
            detail_truncated INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(sensor_id, stream_id)
        );
        CREATE INDEX IF NOT EXISTS idx_sensor_sequence_streams_recent
        ON sensor_sequence_streams(sensor_id, last_seen_at DESC);

        CREATE TABLE IF NOT EXISTS sensor_sequence_ranges (
            sensor_id TEXT NOT NULL,
            stream_id TEXT NOT NULL,
            start_sequence INTEGER NOT NULL,
            end_sequence INTEGER NOT NULL,
            PRIMARY KEY(sensor_id, stream_id, start_sequence),
            FOREIGN KEY(sensor_id, stream_id)
                REFERENCES sensor_sequence_streams(sensor_id, stream_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_sensor_sequence_ranges_end
        ON sensor_sequence_ranges(sensor_id, stream_id, end_sequence)
        """,
    )


def _operator_audit_log(conn: sqlite3.Connection) -> None:
    # Append-only record of operator actions (alert lifecycle, case changes,
    # exports, PCAP/artifact access). Rows are immutable: a BEFORE UPDATE trigger
    # rejects any in-place edit so a logged action cannot be rewritten after the
    # fact. The AUTOINCREMENT id is monotonic, so bounded oldest-first retention
    # pruning (recorded as evidence loss) advances the minimum id transparently
    # while any out-of-band deletion of a mid-sequence row leaves a visible gap.
    _execute_statements(
        conn,
        """
        CREATE TABLE IF NOT EXISTS operator_audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            operator TEXT NOT NULL,
            action TEXT NOT NULL,
            target_type TEXT NOT NULL DEFAULT '',
            target_id TEXT NOT NULL DEFAULT '',
            outcome TEXT NOT NULL DEFAULT 'success',
            source_ip TEXT,
            detail TEXT NOT NULL DEFAULT '{}'
        );
        CREATE INDEX IF NOT EXISTS idx_operator_audit_log_recent
        ON operator_audit_log(id DESC);
        CREATE INDEX IF NOT EXISTS idx_operator_audit_log_operator
        ON operator_audit_log(operator, id DESC);
        CREATE INDEX IF NOT EXISTS idx_operator_audit_log_target
        ON operator_audit_log(target_type, target_id, id DESC)
        """,
    )
    # Executed on its own because the trigger body contains statement separators
    # that the naive single-statement splitter above cannot handle.
    conn.execute(
        """
        CREATE TRIGGER IF NOT EXISTS operator_audit_log_no_update
        BEFORE UPDATE ON operator_audit_log
        BEGIN
            SELECT RAISE(ABORT, 'operator_audit_log is append-only');
        END
        """
    )


def _event_hash_chain(conn: sqlite3.Connection) -> None:
    # Existing rows stay unchained (NULL): their history cannot be vouched for
    # retroactively, and verification reports them as ``unchained_legacy``.
    columns = _column_names(conn, "events")
    for name, ddl in (
        ("chain_seq", "INTEGER"),
        ("prev_hash", "TEXT"),
        ("record_hash", "TEXT"),
    ):
        if name not in columns:
            conn.execute(f"ALTER TABLE events ADD COLUMN {name} {ddl}")
    _execute_statements(
        conn,
        """
        CREATE UNIQUE INDEX IF NOT EXISTS idx_events_chain_seq ON events(chain_seq);
        CREATE TABLE IF NOT EXISTS event_chain_head (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            last_seq INTEGER NOT NULL,
            last_hash TEXT NOT NULL
        )
        """,
    )


def _alert_disposition(conn: sqlite3.Connection) -> None:
    # Analyst closure outcome for a detection alert: true/false positive or
    # benign. NULL means "not yet dispositioned" — existing alerts stay NULL so
    # no retroactive verdict is invented. This is analyst-assigned context
    # (derived), never observed telemetry.
    if "disposition" not in _column_names(conn, "alerts"):
        conn.execute("ALTER TABLE alerts ADD COLUMN disposition TEXT")
    _execute_statements(
        conn,
        "CREATE INDEX IF NOT EXISTS idx_alerts_rule_disposition ON alerts(rule_id, disposition)",
    )


def _collector_counters(conn: sqlite3.Connection) -> None:
    # Monotonic collector-side operational counters (ingest rejections,
    # auth/signature/replay failures, load-shedding). Keys are a fixed internal
    # vocabulary — never attacker-supplied — so they cannot be used to inflate
    # the table unboundedly.
    _execute_statements(
        conn,
        """
        CREATE TABLE IF NOT EXISTS collector_counters (
            name TEXT PRIMARY KEY,
            count INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT
        )
        """,
    )


def _case_hypotheses(conn: sqlite3.Connection) -> None:
    # Explicitly non-factual analyst hypotheses, kept separate from evidence
    # references and from the factual summary/conclusion so a possibility is
    # never mistaken for observed fact. Existing rows default to ''.
    if "hypotheses" not in _column_names(conn, "cases"):
        conn.execute("ALTER TABLE cases ADD COLUMN hypotheses TEXT NOT NULL DEFAULT ''")


def _alert_lifecycle_timestamps(conn: sqlite3.Connection) -> None:
    # Transition timestamps that make MTTA/MTTR measurable: when the alert first
    # left 'new' (acknowledged) and when it was closed. Existing rows stay NULL
    # so no response time is invented for alerts triaged before this migration.
    columns = _column_names(conn, "alerts")
    for name in ("acknowledged_at", "closed_at"):
        if name not in columns:
            conn.execute(f"ALTER TABLE alerts ADD COLUMN {name} TEXT")


def _case_workflow_fields(conn: sqlite3.Connection) -> None:
    # SOC workflow metadata on cases. All analyst-authored classification
    # (derived), never observed telemetry. Existing rows keep NULL/'' so no
    # value is invented retroactively; `priority` defaults to 'normal' at
    # creation time in the application layer.
    columns = _column_names(conn, "cases")
    for name, ddl in (
        ("owner", "TEXT"),
        ("priority", "TEXT"),
        ("conclusion", "TEXT NOT NULL DEFAULT ''"),
    ):
        if name not in columns:
            conn.execute(f"ALTER TABLE cases ADD COLUMN {name} {ddl}")


# Append new migrations at the end with the next integer version. Never edit or
# reorder a migration that has been released: deployed databases already recorded it.
MIGRATIONS: tuple[Migration, ...] = (
    Migration(1, "baseline_unversioned_schema", _baseline),
    Migration(2, "sensor_heartbeats", _sensor_heartbeats),
    Migration(3, "detection_suppressions", _detection_suppressions),
    Migration(4, "sensor_replay_nonces", _sensor_replay_nonces),
    Migration(5, "sensor_sequences", _sensor_sequences),
    Migration(6, "event_hash_chain", _event_hash_chain),
    Migration(7, "operator_audit_log", _operator_audit_log),
    Migration(8, "alert_disposition", _alert_disposition),
    Migration(9, "case_workflow_fields", _case_workflow_fields),
    Migration(10, "alert_lifecycle_timestamps", _alert_lifecycle_timestamps),
    Migration(11, "case_hypotheses", _case_hypotheses),
    Migration(12, "collector_counters", _collector_counters),
)

LATEST_SCHEMA_VERSION = MIGRATIONS[-1].version

_LEDGER = """
    CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TEXT NOT NULL
    )
"""


def validate_migrations(migrations: tuple[Migration, ...]) -> None:
    if not migrations:
        raise ValueError("at least one migration is required")
    for expected, migration in enumerate(migrations, start=1):
        if migration.version != expected:
            raise ValueError(
                f"migration versions must be contiguous from 1; expected {expected}, got {migration.version}"
            )


def schema_version(conn: sqlite3.Connection) -> int:
    return int(conn.execute("PRAGMA user_version").fetchone()[0])


def _database_path(conn: sqlite3.Connection) -> Path | None:
    for _sequence, name, path in conn.execute("PRAGMA database_list"):
        if name == "main" and path:
            return Path(str(path)).resolve()
    return None


def _has_existing_schema(conn: sqlite3.Connection) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' AND type IN ('table','index','view','trigger') LIMIT 1"
    ).fetchone() is not None


def _backup_before_migration(
    conn: sqlite3.Connection,
    *,
    current: int,
    latest: int,
    destination_dir: str | Path | None,
    keep: int,
) -> Path | None:
    """Create a coherent online copy while the migration write lock is held.

    A separate read-only connection performs the SQLite backup. The caller's
    ``BEGIN IMMEDIATE`` prevents schema writers from changing the source until
    the copy is complete, while readers remain available in WAL mode.
    """
    source = _database_path(conn)
    if source is None or not _has_existing_schema(conn):
        return None
    backup_dir = Path(destination_dir) if destination_dir is not None else source.parent / "backups"
    try:
        return backup_database(
            source,
            backup_dir,
            keep=keep,
            name_prefix=f"aegis-pre-migration-v{current}-to-v{latest}",
        )
    except (OSError, sqlite3.Error, ValueError) as exc:
        raise MigrationBackupError(
            f"automatic pre-migration backup failed for schema v{current} -> v{latest}"
        ) from exc


def apply_migrations(
    conn: sqlite3.Connection,
    migrations: tuple[Migration, ...] = MIGRATIONS,
    *,
    backup_dir: str | Path | None = None,
    backup_keep: int = 14,
) -> list[int]:
    """Bring the database to the latest schema version and return the versions applied.

    A non-empty on-disk database is backed up through SQLite's online backup
    API after acquiring the migration write lock and before the first schema
    change. Backup failure aborts the upgrade without changing the schema.
    """
    validate_migrations(migrations)
    latest = migrations[-1].version
    current = schema_version(conn)
    if current > latest:
        raise SchemaVersionError(
            f"database schema version {current} is newer than supported version {latest}; "
            "upgrade AEGIS-NEXUS or restore a compatible backup"
        )
    if current == latest:
        return []

    applied: list[int] = []
    backup_taken = False
    previous_isolation = conn.isolation_level
    conn.isolation_level = None  # explicit transaction control below
    try:
        for migration in migrations:
            # BEGIN IMMEDIATE takes the write lock first, so concurrent workers
            # re-read the version under the lock and never apply a step twice.
            conn.execute("BEGIN IMMEDIATE")
            try:
                if schema_version(conn) >= migration.version:
                    conn.execute("COMMIT")
                    continue
                if not backup_taken:
                    locked_version = schema_version(conn)
                    _backup_before_migration(
                        conn,
                        current=locked_version,
                        latest=latest,
                        destination_dir=backup_dir,
                        keep=backup_keep,
                    )
                    backup_taken = True
                migration.apply(conn)
                conn.execute(_LEDGER)
                conn.execute(
                    "INSERT OR REPLACE INTO schema_migrations(version,name,applied_at) VALUES(?,?,?)",
                    (migration.version, migration.name, datetime.now(timezone.utc).isoformat()),
                )
                conn.execute(f"PRAGMA user_version={int(migration.version)}")
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            applied.append(migration.version)
    finally:
        conn.isolation_level = previous_isolation
    return applied


def applied_migrations(conn: sqlite3.Connection) -> list[dict[str, object]]:
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
    ).fetchone()
    if not exists:
        return []
    return [
        {"version": int(row[0]), "name": str(row[1]), "applied_at": str(row[2])}
        for row in conn.execute("SELECT version,name,applied_at FROM schema_migrations ORDER BY version")
    ]
