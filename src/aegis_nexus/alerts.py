from __future__ import annotations

import json
import sqlite3
import statistics
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .sqlite_conn import connect as sqlite_connect
from .migrations import apply_migrations, enable_wal
from .store_common import SIM_SESSION_PREFIX, prefix_scope_sql


ALERT_STATUSES = {"new", "acknowledged", "investigating", "closed"}
# Analyst closure outcomes. NULL/absent means "not yet dispositioned"; these are
# derived analyst verdicts, never observed telemetry or ground truth.
ALERT_DISPOSITIONS = {"true_positive", "false_positive", "benign"}
STATISTICS_SCHEMA_VERSION = "1.0"


class AlertStore:
    def __init__(self, path: str):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._init()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite_connect(self.path)
        conn.row_factory = sqlite3.Row
        enable_wal(conn)
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    def _init(self) -> None:
        with self.connect() as conn:
            apply_migrations(conn)

    def record(self, finding: dict[str, Any], event_timestamp: str) -> dict[str, Any]:
        now = self._now()
        source_ip = finding.get("source_ip")
        session_id = finding.get("session_id")
        with self.connect() as conn:
            existing = conn.execute(
                """
                SELECT id FROM alerts
                WHERE rule_id=? AND rule_version=?
                  AND COALESCE(source_ip,'')=COALESCE(?, '')
                  AND COALESCE(session_id,'')=COALESCE(?, '')
                  AND status!='closed'
                ORDER BY last_seen DESC LIMIT 1
                """,
                (finding["rule_id"], finding["rule_version"], source_ip, session_id),
            ).fetchone()
            if existing:
                alert_id = existing["id"]
                conn.execute(
                    "UPDATE alerts SET last_seen=?,occurrence_count=occurrence_count+1,updated_at=? WHERE id=?",
                    (event_timestamp, now, alert_id),
                )
            else:
                alert_id = "alert_" + uuid.uuid4().hex[:20]
                conn.execute(
                    """
                    INSERT INTO alerts(
                        id,schema_version,rule_id,rule_version,title,description,severity,confidence,
                        source_ip,session_id,status,first_seen,last_seen,occurrence_count,created_at,updated_at
                    ) VALUES(?,?,?,?,?,?,?,?,?,?, 'new',?,?,1,?,?)
                    """,
                    (
                        alert_id, finding["schema_version"], finding["rule_id"], finding["rule_version"],
                        finding["title"], finding.get("description", ""), finding["severity"],
                        int(finding["confidence"]), source_ip, session_id, event_timestamp,
                        event_timestamp, now, now,
                    ),
                )
            for evidence in finding.get("evidence", [])[:128]:
                if not isinstance(evidence, dict):
                    continue
                evidence_type = str(evidence.get("type") or "")[:32]
                evidence_id = str(evidence.get("id") or "")[:128]
                if evidence_type and evidence_id:
                    conn.execute(
                        "INSERT OR IGNORE INTO alert_evidence(alert_id,evidence_type,evidence_id,added_at) VALUES(?,?,?,?)",
                        (alert_id, evidence_type, evidence_id, now),
                    )
        return self.get(alert_id) or {}

    def _hydrate(self, conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["evidence"] = [
            dict(r) for r in conn.execute(
                "SELECT evidence_type AS type,evidence_id AS id,added_at FROM alert_evidence WHERE alert_id=? ORDER BY added_at,id",
                (item["id"],),
            ).fetchall()
        ]
        item["tags"] = [
            r["tag"] for r in conn.execute(
                "SELECT tag FROM alert_tags WHERE alert_id=? ORDER BY tag COLLATE NOCASE", (item["id"],)
            ).fetchall()
        ]
        item["notes"] = [
            dict(r) for r in conn.execute(
                "SELECT id,body,created_at FROM alert_notes WHERE alert_id=? ORDER BY id", (item["id"],)
            ).fetchall()
        ]
        item["classification_provenance"] = "detection_rule"
        item["related_iocs"] = []
        item["related_session_ids"] = [item["session_id"]] if item.get("session_id") else []
        events_table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='events'"
        ).fetchone()
        if events_table:
            event_ids = [entry["id"] for entry in item["evidence"] if entry.get("type") == "event"][:128]
            if event_ids:
                placeholders = ",".join("?" for _ in event_ids)
                rows = conn.execute(
                    f"SELECT id,session_id,derived FROM events WHERE id IN ({placeholders})",
                    event_ids,
                ).fetchall()
                seen_iocs: set[tuple[str, str]] = set()
                sessions = set(item["related_session_ids"])
                for event_row in rows:
                    if event_row["session_id"]:
                        sessions.add(str(event_row["session_id"]))
                    try:
                        derived = json.loads(event_row["derived"]) if event_row["derived"] else {}
                    except (TypeError, json.JSONDecodeError):
                        derived = {}
                    for ioc in derived.get("ioc", []) if isinstance(derived, dict) else []:
                        if not isinstance(ioc, dict):
                            continue
                        ioc_type = str(ioc.get("type") or "")[:64]
                        value = str(ioc.get("value") or "")[:512]
                        key = (ioc_type, value)
                        if not ioc_type or not value or key in seen_iocs:
                            continue
                        seen_iocs.add(key)
                        item["related_iocs"].append({
                            "type": ioc_type,
                            "value": value,
                            "evidence_event_id": event_row["id"],
                            "provenance": "derived",
                        })
                        if len(item["related_iocs"]) >= 128:
                            break
                    if len(item["related_iocs"]) >= 128:
                        break
                item["related_session_ids"] = sorted(sessions)
        return item

    def get(self, alert_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id[:128],)).fetchone()
            return self._hydrate(conn, row) if row else None

    def list(self, limit: int = 100, status: str | None = None, severity: str | None = None) -> list[dict[str, Any]]:
        clauses, params = [], []
        if scope_clause := prefix_scope_sql("session_id", SIM_SESSION_PREFIX):
            clauses.append(scope_clause)
        if status:
            clauses.append("status=?")
            params.append(status[:32])
        if severity:
            clauses.append("severity=?")
            params.append(severity[:32])
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        params.append(max(1, min(int(limit), 300)))
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM alerts{where} ORDER BY last_seen DESC,id DESC LIMIT ?", params
            ).fetchall()
            return [self._hydrate(conn, row) for row in rows]

    def update(
        self,
        alert_id: str,
        *,
        status: str | None = None,
        tags: list[str] | None = None,
        disposition: str | None = None,
    ) -> dict[str, Any] | None:
        if status is not None and status not in ALERT_STATUSES:
            raise ValueError("invalid_alert_status")
        if disposition is not None and disposition not in ALERT_DISPOSITIONS:
            raise ValueError("invalid_alert_disposition")
        now = self._now()
        with self.connect() as conn:
            existing = conn.execute(
                "SELECT status,acknowledged_at,closed_at FROM alerts WHERE id=?", (alert_id[:128],)
            ).fetchone()
            if not existing:
                return None
            if status is not None:
                conn.execute("UPDATE alerts SET status=?,updated_at=? WHERE id=?", (status, now, alert_id[:128]))
                # First move away from 'new' stamps acknowledgement time (MTTA);
                # moving to 'closed' stamps close time (MTTR). Both are set once
                # and never rewound, so metrics stay monotonic.
                if status != "new" and not existing["acknowledged_at"]:
                    conn.execute(
                        "UPDATE alerts SET acknowledged_at=? WHERE id=?", (now, alert_id[:128])
                    )
                if status == "closed" and not existing["closed_at"]:
                    conn.execute("UPDATE alerts SET closed_at=? WHERE id=?", (now, alert_id[:128]))
            if disposition is not None:
                conn.execute(
                    "UPDATE alerts SET disposition=?,updated_at=? WHERE id=?",
                    (disposition, now, alert_id[:128]),
                )
            if tags is not None:
                conn.execute("DELETE FROM alert_tags WHERE alert_id=?", (alert_id[:128],))
                for tag in tags[:32]:
                    clean = str(tag).strip()[:64]
                    if clean:
                        conn.execute("INSERT OR IGNORE INTO alert_tags(alert_id,tag) VALUES(?,?)", (alert_id[:128], clean))
                conn.execute("UPDATE alerts SET updated_at=? WHERE id=?", (now, alert_id[:128]))
        return self.get(alert_id)

    def statistics(self, hours: int | None = None) -> dict[str, Any]:
        """Per-rule alert hit counts and analyst closure outcomes.

        Outcomes are analyst-assigned dispositions (derived context), not ground
        truth; the false-positive rate reflects triage decisions over the alerts
        that have been dispositioned, not detector accuracy in the abstract.
        When ``hours`` is given, only alerts created in that window are counted.
        """
        scope_clause = prefix_scope_sql("session_id", SIM_SESSION_PREFIX)
        where = f" WHERE {scope_clause}" if scope_clause else ""
        params: list[Any] = []
        if hours is not None:
            since = (datetime.now(timezone.utc) - timedelta(hours=max(1, min(int(hours), 8760)))).isoformat()
            where += (" AND" if where else " WHERE") + " created_at >= ?"
            params.append(since)
        with self.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT rule_id, rule_version, status, disposition,
                       COUNT(*) AS alerts, SUM(occurrence_count) AS occurrences
                FROM alerts{where}
                GROUP BY rule_id, rule_version, status, disposition
                """,
                params,
            ).fetchall()

        rules: dict[str, dict[str, Any]] = {}
        for row in rows:
            key = str(row["rule_id"])
            entry = rules.setdefault(
                key,
                {
                    "rule_id": key,
                    "rule_versions": set(),
                    "alerts": 0,
                    "occurrences": 0,
                    "open": 0,
                    "closed": 0,
                    "dispositions": {"true_positive": 0, "false_positive": 0, "benign": 0, "unset": 0},
                },
            )
            entry["rule_versions"].add(str(row["rule_version"]))
            count = int(row["alerts"] or 0)
            entry["alerts"] += count
            entry["occurrences"] += int(row["occurrences"] or 0)
            if row["status"] == "closed":
                entry["closed"] += count
            else:
                entry["open"] += count
            disposition = row["disposition"] if row["disposition"] in ALERT_DISPOSITIONS else "unset"
            entry["dispositions"][disposition] += count

        result = []
        for entry in rules.values():
            tp = entry["dispositions"]["true_positive"]
            fp = entry["dispositions"]["false_positive"]
            dispositioned = tp + fp
            entry["rule_versions"] = sorted(entry["rule_versions"])
            entry["false_positive_rate"] = round(fp / dispositioned, 4) if dispositioned else None
            result.append(entry)
        result.sort(key=lambda item: (-item["alerts"], item["rule_id"]))

        return {
            "schema_version": STATISTICS_SCHEMA_VERSION,
            "caveat": (
                "Hit counts are observed alert volume; dispositions are analyst "
                "verdicts (derived), not ground truth. The false-positive rate is "
                "computed only over dispositioned alerts and does not establish "
                "detector accuracy or attribution."
            ),
            "rules": result,
        }

    @staticmethod
    def _parse_iso(value: Any) -> datetime | None:
        if not isinstance(value, str) or not value:
            return None
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)

    @staticmethod
    def _summarize_seconds(values: list[float]) -> dict[str, Any]:
        if not values:
            return {"count": 0, "mean_seconds": None, "median_seconds": None,
                    "p95_seconds": None, "max_seconds": None}
        ordered = sorted(values)
        # Nearest-rank p95 (no interpolation, no numpy dependency).
        rank = max(1, (95 * len(ordered) + 99) // 100)
        return {
            "count": len(ordered),
            "mean_seconds": round(statistics.fmean(ordered), 2),
            "median_seconds": round(statistics.median(ordered), 2),
            "p95_seconds": round(ordered[rank - 1], 2),
            "max_seconds": round(ordered[-1], 2),
        }

    def response_metrics(self, hours: int | None = None) -> dict[str, Any]:
        """Aggregate MTTA (time-to-acknowledge) and MTTR (time-to-close).

        Durations are derived from alert lifecycle transition timestamps and
        measure analyst workflow latency, not detector performance. Alerts
        triaged before lifecycle timestamps existed carry NULL transition times
        and are simply excluded (never counted as zero).
        """
        clauses = ["created_at IS NOT NULL"]
        if scope_clause := prefix_scope_sql("session_id", SIM_SESSION_PREFIX):
            clauses.append(scope_clause)
        params: list[Any] = []
        if hours is not None:
            since = (datetime.now(timezone.utc) - timedelta(hours=max(1, min(int(hours), 8760)))).isoformat()
            clauses.append("created_at >= ?")
            params.append(since)
        where = " WHERE " + " AND ".join(clauses)
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT created_at, acknowledged_at, closed_at FROM alerts{where}", params
            ).fetchall()

        acknowledge: list[float] = []
        close: list[float] = []
        for row in rows:
            created = self._parse_iso(row["created_at"])
            if created is None:
                continue
            ack = self._parse_iso(row["acknowledged_at"])
            closed = self._parse_iso(row["closed_at"])
            if ack is not None and ack >= created:
                acknowledge.append((ack - created).total_seconds())
            if closed is not None and closed >= created:
                close.append((closed - created).total_seconds())

        return {
            "schema_version": STATISTICS_SCHEMA_VERSION,
            "window_hours": hours,
            "total_alerts": len(rows),
            "time_to_acknowledge": self._summarize_seconds(acknowledge),
            "time_to_close": self._summarize_seconds(close),
            "caveat": (
                "MTTA/MTTR are derived from alert lifecycle transition timestamps "
                "and measure analyst response latency, not detector accuracy. "
                "Alerts without a recorded transition are excluded, never counted "
                "as zero."
            ),
        }

    def add_note(self, alert_id: str, body: str) -> dict[str, Any] | None:
        clean = str(body).strip()
        if not clean or len(clean) > 4000:
            raise ValueError("invalid_alert_note")
        now = self._now()
        with self.connect() as conn:
            if not conn.execute("SELECT 1 FROM alerts WHERE id=?", (alert_id[:128],)).fetchone():
                return None
            count = conn.execute("SELECT COUNT(*) AS count FROM alert_notes WHERE alert_id=?", (alert_id[:128],)).fetchone()["count"]
            if int(count) >= 500:
                raise ValueError("alert_note_limit")
            conn.execute("INSERT INTO alert_notes(alert_id,body,created_at) VALUES(?,?,?)", (alert_id[:128], clean, now))
            conn.execute("UPDATE alerts SET updated_at=? WHERE id=?", (now, alert_id[:128]))
        return self.get(alert_id)
