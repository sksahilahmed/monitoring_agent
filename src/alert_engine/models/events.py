"""Core domain models for the Alert Engine.

Every adapter normalises raw platform data into an ``AlertEvent``.  The engine
pipeline enriches, correlates, assesses, and finally dispatches events using
these shared types.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


# ── Enumerations ─────────────────────────────────────────────────────

class Severity(str, Enum):
    """Alert severity – drives routing decisions."""
    INFO = "info"
    MINOR = "minor"
    MAJOR = "major"
    CRITICAL = "critical"


class ActionKind(str, Enum):
    """What to do with an assessed event."""
    SUPPRESS = "suppress"
    NOTIFY = "notify"
    TICKET = "ticket"
    TICKET_AND_NOTIFY = "ticket+notify"


class EventStatus(str, Enum):
    """Processing status of an event inside the pipeline."""
    NEW = "new"
    SUPPRESSED = "suppressed"
    ACTIONED = "actioned"


# ── Alert Event ──────────────────────────────────────────────────────

class AlertEvent(BaseModel):
    """Normalised failure event – the lingua franca of the engine."""

    # Identity
    event_id: str = Field(default="", description="Unique id (set by adapter or engine)")
    source: str = Field(..., description="Adapter name, e.g. 'airflow'")
    environment: str = Field(default="unknown", description="prod / staging / dev")

    # Job identifiers
    job_name: str = Field(..., description="DAG id / job name")
    task_name: str = Field(default="", description="Task id within the job (optional)")
    run_id: str = Field(default="", description="Execution / run identifier")

    # Timestamps (always UTC)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    # Failure details
    error_message: str = Field(default="")
    error_signature: str = Field(default="", description="Stable hash/pattern of the error")
    severity_hint: Severity = Field(default=Severity.MAJOR)

    # Raw payload from the source (for debugging/enrichment)
    raw_payload: dict[str, Any] = Field(default_factory=dict)

    # Enrichment (filled by engine)
    owner_team: str = Field(default="")
    runbook_url: str = Field(default="")
    tags: dict[str, str] = Field(default_factory=dict)

    # Assessment (filled by engine)
    fingerprint: str = Field(default="")
    severity: Severity = Field(default=Severity.MAJOR)
    action: ActionKind = Field(default=ActionKind.TICKET_AND_NOTIFY)
    status: EventStatus = Field(default=EventStatus.NEW)

    # Dispatch results
    jira_issue_key: str = Field(default="")
    teams_notified: bool = Field(default=False)

    def compute_fingerprint(self) -> str:
        """Deterministic fingerprint from stable identifiers."""
        parts = [
            self.source,
            self.environment,
            self.job_name,
            self.task_name,
            self.error_signature,
        ]
        raw = "|".join(p.strip().lower() for p in parts)
        self.fingerprint = hashlib.sha256(raw.encode()).hexdigest()[:16]
        return self.fingerprint


# ── Suppression Record ───────────────────────────────────────────────

class SuppressionRecord(BaseModel):
    """Why an event was suppressed."""
    event_id: str
    fingerprint: str
    rule_name: str = ""
    reason: str = ""
    suppressed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


# ── Action Record ────────────────────────────────────────────────────

class ActionRecord(BaseModel):
    """Record of an action taken (ticket created, notification sent)."""
    event_id: str
    fingerprint: str
    action_type: str = ""          # "jira" | "teams"
    detail: str = ""               # issue key, HTTP status, etc.
    acted_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


# ── Fingerprint State ────────────────────────────────────────────────

class FingerprintState(BaseModel):
    """Correlation state for a fingerprint."""
    fingerprint: str
    first_seen: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    occurrence_count: int = 1
    open_jira_key: str = ""
    last_notified_at: datetime | None = None
    is_active: bool = True
