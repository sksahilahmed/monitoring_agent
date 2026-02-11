"""SQLite storage backend.

MVP-grade persistence.  All datetimes are stored as ISO-8601 strings in UTC.
Thread-safe via ``check_same_thread=False`` + a simple connection-per-call
pattern (adequate for a single-process polling service).
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from alert_engine.models.events import (
    ActionRecord,
    AlertEvent,
    EventStatus,
    FingerprintState,
    Severity,
    ActionKind,
    SuppressionRecord,
)

_ISO = "%Y-%m-%dT%H:%M:%S+00:00"


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime(_ISO)


def _parse_dt(val: str | None) -> datetime | None:
    if not val:
        return None
    return datetime.fromisoformat(val)


class SQLiteStorage:
    """Implements :class:`~alert_engine.storage.base.StorageBackend`."""

    def __init__(self, db_path: str = "data/alert_engine.db") -> None:
        self._db_path = db_path

    # ── helpers ──────────────────────────────────────────────────────

    def _conn(self) -> sqlite3.Connection:
        Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self._db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    # ── lifecycle ────────────────────────────────────────────────────

    def initialise(self) -> None:
        conn = self._conn()
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS event_log (
                event_id        TEXT PRIMARY KEY,
                source          TEXT,
                environment     TEXT,
                job_name        TEXT,
                task_name       TEXT,
                run_id          TEXT,
                timestamp       TEXT,
                detected_at     TEXT,
                error_message   TEXT,
                error_signature TEXT,
                severity_hint   TEXT,
                raw_payload     TEXT,
                owner_team      TEXT,
                runbook_url     TEXT,
                tags            TEXT,
                fingerprint     TEXT,
                severity        TEXT,
                action          TEXT,
                status          TEXT,
                jira_issue_key  TEXT,
                teams_notified  INTEGER DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_event_fingerprint
                ON event_log(fingerprint);
            CREATE INDEX IF NOT EXISTS idx_event_timestamp
                ON event_log(detected_at);

            CREATE TABLE IF NOT EXISTS suppressed_log (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id        TEXT,
                fingerprint     TEXT,
                rule_name       TEXT,
                reason          TEXT,
                suppressed_at   TEXT
            );

            CREATE TABLE IF NOT EXISTS action_log (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id        TEXT,
                fingerprint     TEXT,
                action_type     TEXT,
                detail          TEXT,
                acted_at        TEXT
            );

            CREATE TABLE IF NOT EXISTS fingerprint_state (
                fingerprint       TEXT PRIMARY KEY,
                first_seen        TEXT,
                last_seen         TEXT,
                occurrence_count  INTEGER DEFAULT 1,
                open_jira_key     TEXT DEFAULT '',
                last_notified_at  TEXT,
                is_active         INTEGER DEFAULT 1
            );
            """
        )
        conn.commit()
        conn.close()

    def close(self) -> None:
        pass  # connections are short-lived

    # ── event_log ────────────────────────────────────────────────────

    def save_event(self, event: AlertEvent) -> None:
        conn = self._conn()
        conn.execute(
            """INSERT OR REPLACE INTO event_log
               (event_id, source, environment, job_name, task_name, run_id,
                timestamp, detected_at, error_message, error_signature,
                severity_hint, raw_payload, owner_team, runbook_url, tags,
                fingerprint, severity, action, status, jira_issue_key,
                teams_notified)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                event.event_id,
                event.source,
                event.environment,
                event.job_name,
                event.task_name,
                event.run_id,
                event.timestamp.isoformat(),
                event.detected_at.isoformat(),
                event.error_message,
                event.error_signature,
                event.severity_hint.value,
                json.dumps(event.raw_payload),
                event.owner_team,
                event.runbook_url,
                json.dumps(event.tags),
                event.fingerprint,
                event.severity.value,
                event.action.value,
                event.status.value,
                event.jira_issue_key,
                1 if event.teams_notified else 0,
            ),
        )
        conn.commit()
        conn.close()

    def get_events(
        self,
        *,
        since: datetime | None = None,
        fingerprint: str | None = None,
        limit: int = 100,
    ) -> Sequence[AlertEvent]:
        conn = self._conn()
        sql = "SELECT * FROM event_log WHERE 1=1"
        params: list = []
        if since:
            sql += " AND detected_at >= ?"
            params.append(since.isoformat())
        if fingerprint:
            sql += " AND fingerprint = ?"
            params.append(fingerprint)
        sql += " ORDER BY detected_at DESC LIMIT ?"
        params.append(limit)
        rows = conn.execute(sql, params).fetchall()
        conn.close()
        return [self._row_to_event(r) for r in rows]

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> AlertEvent:
        return AlertEvent(
            event_id=row["event_id"],
            source=row["source"],
            environment=row["environment"],
            job_name=row["job_name"],
            task_name=row["task_name"],
            run_id=row["run_id"],
            timestamp=_parse_dt(row["timestamp"]) or datetime.now(timezone.utc),
            detected_at=_parse_dt(row["detected_at"]) or datetime.now(timezone.utc),
            error_message=row["error_message"] or "",
            error_signature=row["error_signature"] or "",
            severity_hint=Severity(row["severity_hint"]) if row["severity_hint"] else Severity.MAJOR,
            raw_payload=json.loads(row["raw_payload"]) if row["raw_payload"] else {},
            owner_team=row["owner_team"] or "",
            runbook_url=row["runbook_url"] or "",
            tags=json.loads(row["tags"]) if row["tags"] else {},
            fingerprint=row["fingerprint"] or "",
            severity=Severity(row["severity"]) if row["severity"] else Severity.MAJOR,
            action=ActionKind(row["action"]) if row["action"] else ActionKind.TICKET_AND_NOTIFY,
            status=EventStatus(row["status"]) if row["status"] else EventStatus.NEW,
            jira_issue_key=row["jira_issue_key"] or "",
            teams_notified=bool(row["teams_notified"]),
        )

    # ── suppressed_log ───────────────────────────────────────────────

    def save_suppression(self, record: SuppressionRecord) -> None:
        conn = self._conn()
        conn.execute(
            """INSERT INTO suppressed_log
               (event_id, fingerprint, rule_name, reason, suppressed_at)
               VALUES (?,?,?,?,?)""",
            (
                record.event_id,
                record.fingerprint,
                record.rule_name,
                record.reason,
                record.suppressed_at.isoformat(),
            ),
        )
        conn.commit()
        conn.close()

    def get_suppressions(
        self, *, fingerprint: str | None = None, limit: int = 100
    ) -> Sequence[SuppressionRecord]:
        conn = self._conn()
        sql = "SELECT * FROM suppressed_log WHERE 1=1"
        params: list = []
        if fingerprint:
            sql += " AND fingerprint = ?"
            params.append(fingerprint)
        sql += " ORDER BY suppressed_at DESC LIMIT ?"
        params.append(limit)
        rows = conn.execute(sql, params).fetchall()
        conn.close()
        return [
            SuppressionRecord(
                event_id=r["event_id"],
                fingerprint=r["fingerprint"],
                rule_name=r["rule_name"],
                reason=r["reason"],
                suppressed_at=_parse_dt(r["suppressed_at"]) or datetime.now(timezone.utc),
            )
            for r in rows
        ]

    # ── action_log ───────────────────────────────────────────────────

    def save_action(self, record: ActionRecord) -> None:
        conn = self._conn()
        conn.execute(
            """INSERT INTO action_log
               (event_id, fingerprint, action_type, detail, acted_at)
               VALUES (?,?,?,?,?)""",
            (
                record.event_id,
                record.fingerprint,
                record.action_type,
                record.detail,
                record.acted_at.isoformat(),
            ),
        )
        conn.commit()
        conn.close()

    def get_actions(
        self, *, fingerprint: str | None = None, limit: int = 100
    ) -> Sequence[ActionRecord]:
        conn = self._conn()
        sql = "SELECT * FROM action_log WHERE 1=1"
        params: list = []
        if fingerprint:
            sql += " AND fingerprint = ?"
            params.append(fingerprint)
        sql += " ORDER BY acted_at DESC LIMIT ?"
        params.append(limit)
        rows = conn.execute(sql, params).fetchall()
        conn.close()
        return [
            ActionRecord(
                event_id=r["event_id"],
                fingerprint=r["fingerprint"],
                action_type=r["action_type"],
                detail=r["detail"],
                acted_at=_parse_dt(r["acted_at"]) or datetime.now(timezone.utc),
            )
            for r in rows
        ]

    # ── fingerprint_state ────────────────────────────────────────────

    def get_fingerprint_state(self, fingerprint: str) -> FingerprintState | None:
        conn = self._conn()
        row = conn.execute(
            "SELECT * FROM fingerprint_state WHERE fingerprint = ?", (fingerprint,)
        ).fetchone()
        conn.close()
        if not row:
            return None
        return FingerprintState(
            fingerprint=row["fingerprint"],
            first_seen=_parse_dt(row["first_seen"]) or datetime.now(timezone.utc),
            last_seen=_parse_dt(row["last_seen"]) or datetime.now(timezone.utc),
            occurrence_count=row["occurrence_count"],
            open_jira_key=row["open_jira_key"] or "",
            last_notified_at=_parse_dt(row["last_notified_at"]),
            is_active=bool(row["is_active"]),
        )

    def upsert_fingerprint_state(self, state: FingerprintState) -> None:
        conn = self._conn()
        conn.execute(
            """INSERT INTO fingerprint_state
               (fingerprint, first_seen, last_seen, occurrence_count,
                open_jira_key, last_notified_at, is_active)
               VALUES (?,?,?,?,?,?,?)
               ON CONFLICT(fingerprint) DO UPDATE SET
                 last_seen = excluded.last_seen,
                 occurrence_count = excluded.occurrence_count,
                 open_jira_key = excluded.open_jira_key,
                 last_notified_at = excluded.last_notified_at,
                 is_active = excluded.is_active""",
            (
                state.fingerprint,
                state.first_seen.isoformat(),
                state.last_seen.isoformat(),
                state.occurrence_count,
                state.open_jira_key,
                state.last_notified_at.isoformat() if state.last_notified_at else None,
                1 if state.is_active else 0,
            ),
        )
        conn.commit()
        conn.close()

    def get_active_fingerprints(self) -> Sequence[FingerprintState]:
        conn = self._conn()
        rows = conn.execute(
            "SELECT * FROM fingerprint_state WHERE is_active = 1"
        ).fetchall()
        conn.close()
        return [
            FingerprintState(
                fingerprint=r["fingerprint"],
                first_seen=_parse_dt(r["first_seen"]) or datetime.now(timezone.utc),
                last_seen=_parse_dt(r["last_seen"]) or datetime.now(timezone.utc),
                occurrence_count=r["occurrence_count"],
                open_jira_key=r["open_jira_key"] or "",
                last_notified_at=_parse_dt(r["last_notified_at"]),
                is_active=bool(r["is_active"]),
            )
            for r in rows
        ]
