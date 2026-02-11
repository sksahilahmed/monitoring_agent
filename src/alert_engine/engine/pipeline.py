"""Core pipeline orchestrator.

The :class:`AlertPipeline` wires adapters → rules → actions together and
drives a single ``process_once()`` cycle.  The CLI / scheduler calls
this repeatedly.

Design goals:
* Every dependency is injected – clock, HTTP clients, storage, adapters,
  actions – making the pipeline fully testable in isolation.
* The pipeline is stateless between cycles (state lives in storage).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable, Sequence

import structlog

from alert_engine.actions.base import BaseAction
from alert_engine.adapters.base import BaseAdapter
from alert_engine.models.config import EngineConfig
from alert_engine.models.events import (
    ActionKind,
    AlertEvent,
    EventStatus,
    FingerprintState,
    SuppressionRecord,
)
from alert_engine.rules.classification import classify_event
from alert_engine.rules.suppression import run_suppression_rules
from alert_engine.storage.base import StorageBackend

log = structlog.get_logger()


class AlertPipeline:
    """End-to-end: poll → normalise → correlate → assess → dispatch → persist."""

    def __init__(
        self,
        config: EngineConfig,
        storage: StorageBackend,
        adapters: Sequence[BaseAdapter],
        actions: dict[str, BaseAction],          # keyed by name ("jira", "teams")
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.config = config
        self.storage = storage
        self.adapters = adapters
        self.actions = actions
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    # ── public entry point ───────────────────────────────────────────

    def process_once(self) -> list[AlertEvent]:
        """Run one full cycle and return all processed events."""
        all_events: list[AlertEvent] = []

        for adapter in self.adapters:
            try:
                raw_events = adapter.poll()
                log.info(
                    "pipeline.polled",
                    adapter=adapter.name,
                    event_count=len(raw_events),
                )
            except Exception as exc:
                log.error("pipeline.poll.error", adapter=adapter.name, error=str(exc))
                continue

            for event in raw_events:
                processed = self._process_event(event)
                all_events.append(processed)

        return all_events

    # ── per-event pipeline ───────────────────────────────────────────

    def _process_event(self, event: AlertEvent) -> AlertEvent:
        # 1. Fingerprint
        event.compute_fingerprint()

        # 2. Correlate / dedup
        fp_state = self.storage.get_fingerprint_state(event.fingerprint)
        fp_state = self._update_fingerprint_state(event, fp_state)

        # 3. Classify (severity + action)
        event = classify_event(event, self.config.routing)

        # 4. Suppression rules
        suppression = run_suppression_rules(
            event,
            self.config.suppression,
            fp_state,
            clock=self._clock,
        )

        if suppression:
            event.status = EventStatus.SUPPRESSED
            event.action = ActionKind.SUPPRESS
            self.storage.save_suppression(suppression)
            self.storage.save_event(event)
            log.info(
                "pipeline.suppressed",
                fingerprint=event.fingerprint,
                rule=suppression.rule_name,
                reason=suppression.reason,
            )
            return event

        # 5. Dispatch actions
        event.status = EventStatus.ACTIONED
        self._dispatch(event, fp_state)

        # 6. Persist event
        self.storage.save_event(event)

        return event

    # ── correlation ──────────────────────────────────────────────────

    def _update_fingerprint_state(
        self,
        event: AlertEvent,
        existing: FingerprintState | None,
    ) -> FingerprintState:
        now = self._clock()
        if existing is None:
            state = FingerprintState(
                fingerprint=event.fingerprint,
                first_seen=now,
                last_seen=now,
                occurrence_count=1,
            )
        else:
            state = existing
            state.last_seen = now
            state.occurrence_count += 1

        self.storage.upsert_fingerprint_state(state)
        return state

    # ── dispatch ─────────────────────────────────────────────────────

    def _dispatch(self, event: AlertEvent, fp_state: FingerprintState) -> None:
        existing_ticket = fp_state.open_jira_key if fp_state else ""

        need_ticket = event.action in (ActionKind.TICKET, ActionKind.TICKET_AND_NOTIFY)
        need_notify = event.action in (ActionKind.NOTIFY, ActionKind.TICKET_AND_NOTIFY)

        if need_ticket and "jira" in self.actions:
            record = self.actions["jira"].execute(
                event, existing_ticket_key=existing_ticket,
            )
            self.storage.save_action(record)
            # Update fingerprint with ticket key
            if event.jira_issue_key and fp_state:
                fp_state.open_jira_key = event.jira_issue_key
                self.storage.upsert_fingerprint_state(fp_state)

        if need_notify and "teams" in self.actions:
            record = self.actions["teams"].execute(
                event, existing_ticket_key=existing_ticket or event.jira_issue_key,
            )
            self.storage.save_action(record)

        log.info(
            "pipeline.dispatched",
            fingerprint=event.fingerprint,
            action=event.action.value,
            jira=event.jira_issue_key or "n/a",
            teams=event.teams_notified,
        )
