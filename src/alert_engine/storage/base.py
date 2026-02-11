"""Abstract storage interface (Protocol).

Any storage backend (SQLite, Postgres, …) must implement this protocol so
the engine can persist events, suppression records, action records, and
fingerprint state without coupling to a concrete database.
"""

from __future__ import annotations

from datetime import datetime
from typing import Protocol, Sequence

from alert_engine.models.events import (
    ActionRecord,
    AlertEvent,
    FingerprintState,
    SuppressionRecord,
)


class StorageBackend(Protocol):
    """Minimal storage contract used by the engine pipeline."""

    # ── lifecycle ────────────────────────────────────────────────────
    def initialise(self) -> None:
        """Create tables / indexes if they don't exist."""
        ...

    def close(self) -> None: ...

    # ── event_log ────────────────────────────────────────────────────
    def save_event(self, event: AlertEvent) -> None: ...

    def get_events(
        self,
        *,
        since: datetime | None = None,
        fingerprint: str | None = None,
        limit: int = 100,
    ) -> Sequence[AlertEvent]: ...

    # ── suppressed_log ───────────────────────────────────────────────
    def save_suppression(self, record: SuppressionRecord) -> None: ...

    def get_suppressions(
        self, *, fingerprint: str | None = None, limit: int = 100
    ) -> Sequence[SuppressionRecord]: ...

    # ── action_log ───────────────────────────────────────────────────
    def save_action(self, record: ActionRecord) -> None: ...

    def get_actions(
        self, *, fingerprint: str | None = None, limit: int = 100
    ) -> Sequence[ActionRecord]: ...

    # ── fingerprint_state ────────────────────────────────────────────
    def get_fingerprint_state(self, fingerprint: str) -> FingerprintState | None: ...

    def upsert_fingerprint_state(self, state: FingerprintState) -> None: ...

    def get_active_fingerprints(self) -> Sequence[FingerprintState]: ...
