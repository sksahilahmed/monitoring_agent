"""Tests for deduplication and idempotency behaviour.

Verifies:
  - The pipeline does NOT create duplicate tickets for the same fingerprint.
  - Repeated polls with the same events yield comments (not new issues).
  - Suppressed events are logged but never dispatched.
  - Fingerprint state is correctly updated across cycles.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from alert_engine.actions.base import BaseAction
from alert_engine.adapters.base import BaseAdapter
from alert_engine.engine.pipeline import AlertPipeline
from alert_engine.models.config import (
    EngineConfig,
    EngineSettings,
    RoutingSettings,
    SuppressionSettings,
)
from alert_engine.models.events import (
    ActionKind,
    ActionRecord,
    AlertEvent,
    EventStatus,
    FingerprintState,
    Severity,
)
from alert_engine.storage.sqlite import SQLiteStorage


# ── Helpers ──────────────────────────────────────────────────────────

def _make_event(**overrides) -> AlertEvent:
    defaults = dict(
        event_id="evt-dedup-001",
        source="airflow",
        environment="prod",
        job_name="etl_customer_load",
        task_name="extract_crm",
        run_id="run-1",
        error_message="ConnectionError: timeout",
        error_signature="conn_timeout",
        severity_hint=Severity.MAJOR,
    )
    defaults.update(overrides)
    return AlertEvent(**defaults)


class FakeAdapter(BaseAdapter):
    """Adapter that returns pre-configured events."""
    name = "fake"

    def __init__(self, events: list[AlertEvent]):
        self._events = events

    def poll(self):
        return self._events


class FakeJiraAction(BaseAction):
    """Records calls instead of hitting a real Jira instance."""
    name = "jira"

    def __init__(self):
        self.calls: list[dict] = []

    def execute(self, event, *, existing_ticket_key=""):
        self.calls.append({
            "event_id": event.event_id,
            "fingerprint": event.fingerprint,
            "existing_key": existing_ticket_key,
        })
        if existing_ticket_key:
            event.jira_issue_key = existing_ticket_key
            return ActionRecord(
                event_id=event.event_id,
                fingerprint=event.fingerprint,
                action_type="jira",
                detail=f"commented:{existing_ticket_key}",
            )
        else:
            key = f"OPS-{len(self.calls)}"
            event.jira_issue_key = key
            return ActionRecord(
                event_id=event.event_id,
                fingerprint=event.fingerprint,
                action_type="jira",
                detail=f"created:{key}",
            )


class FakeTeamsAction(BaseAction):
    """Records Teams notification calls."""
    name = "teams"

    def __init__(self):
        self.calls: list[str] = []

    def execute(self, event, *, existing_ticket_key=""):
        self.calls.append(event.event_id)
        event.teams_notified = True
        return ActionRecord(
            event_id=event.event_id,
            fingerprint=event.fingerprint,
            action_type="teams",
            detail="sent:test-channel",
        )


@pytest.fixture()
def storage(tmp_path):
    db = SQLiteStorage(db_path=str(tmp_path / "test.db"))
    db.initialise()
    return db


@pytest.fixture()
def config():
    return EngineConfig(
        engine=EngineSettings(db_path=":memory:"),
        routing=RoutingSettings(
            severity_actions={
                "major": "ticket+notify",
                "critical": "ticket+notify",
                "minor": "notify",
                "info": "suppress",
            }
        ),
        suppression=SuppressionSettings(),
    )


# ── Tests ────────────────────────────────────────────────────────────

class TestDeduplication:
    def test_first_occurrence_creates_ticket(self, storage, config):
        jira = FakeJiraAction()
        teams = FakeTeamsAction()
        event = _make_event()

        pipeline = AlertPipeline(
            config=config,
            storage=storage,
            adapters=[FakeAdapter([event])],
            actions={"jira": jira, "teams": teams},
        )
        results = pipeline.process_once()

        assert len(results) == 1
        assert results[0].status == EventStatus.ACTIONED
        assert len(jira.calls) == 1
        assert jira.calls[0]["existing_key"] == ""  # no existing ticket
        assert "created" in results[0].jira_issue_key or results[0].jira_issue_key.startswith("OPS-")

    def test_second_occurrence_updates_ticket(self, storage, config):
        jira = FakeJiraAction()
        teams = FakeTeamsAction()
        event1 = _make_event(event_id="evt-1", run_id="run-1")
        event2 = _make_event(event_id="evt-2", run_id="run-2")

        pipeline = AlertPipeline(
            config=config,
            storage=storage,
            adapters=[FakeAdapter([event1])],
            actions={"jira": jira, "teams": teams},
        )
        # First cycle
        pipeline.process_once()
        assert len(jira.calls) == 1
        created_key = jira.calls[0].get("existing_key", "")
        assert created_key == ""  # was a create

        # Second cycle with same fingerprint
        pipeline.adapters = [FakeAdapter([event2])]
        pipeline.process_once()
        assert len(jira.calls) == 2
        # Second call should pass the existing ticket key
        assert jira.calls[1]["existing_key"] != ""

    def test_no_duplicate_tickets_on_same_cycle(self, storage, config):
        """Two events with the same fingerprint in one cycle should not
        create two separate tickets."""
        jira = FakeJiraAction()
        teams = FakeTeamsAction()
        event1 = _make_event(event_id="evt-1", run_id="run-1")
        event2 = _make_event(event_id="evt-2", run_id="run-2")

        pipeline = AlertPipeline(
            config=config,
            storage=storage,
            adapters=[FakeAdapter([event1, event2])],
            actions={"jira": jira, "teams": teams},
        )
        results = pipeline.process_once()

        assert len(results) == 2
        # First event creates, second updates
        assert jira.calls[0]["existing_key"] == ""
        assert jira.calls[1]["existing_key"] != ""

    def test_fingerprint_counter_increments(self, storage, config):
        event1 = _make_event(event_id="evt-1")
        event2 = _make_event(event_id="evt-2")

        pipeline = AlertPipeline(
            config=config,
            storage=storage,
            adapters=[FakeAdapter([event1])],
            actions={"jira": FakeJiraAction(), "teams": FakeTeamsAction()},
        )
        pipeline.process_once()
        fp = event1.fingerprint
        state = storage.get_fingerprint_state(fp)
        assert state is not None
        assert state.occurrence_count == 1

        pipeline.adapters = [FakeAdapter([event2])]
        pipeline.process_once()
        state2 = storage.get_fingerprint_state(fp)
        assert state2 is not None
        assert state2.occurrence_count == 2


class TestIdempotency:
    def test_suppressed_events_not_dispatched(self, storage, config):
        """If an event matches a suppression rule, no Jira/Teams calls."""
        config.suppression = SuppressionSettings(
            false_positives=[
                {
                    "name": "catch-all",
                    "signature_pattern": ".*timeout.*",
                    "dag_pattern": ".*",
                }
            ]
        )
        jira = FakeJiraAction()
        teams = FakeTeamsAction()
        event = _make_event(error_message="ConnectionError: timeout")

        pipeline = AlertPipeline(
            config=config,
            storage=storage,
            adapters=[FakeAdapter([event])],
            actions={"jira": jira, "teams": teams},
        )
        results = pipeline.process_once()

        assert len(results) == 1
        assert results[0].status == EventStatus.SUPPRESSED
        assert len(jira.calls) == 0
        assert len(teams.calls) == 0

    def test_suppressed_event_logged_with_reason(self, storage, config):
        config.suppression = SuppressionSettings(
            false_positives=[
                {
                    "name": "timeout-fp",
                    "signature_pattern": ".*timeout.*",
                    "dag_pattern": ".*",
                }
            ]
        )
        event = _make_event(error_message="ConnectionError: timeout")

        pipeline = AlertPipeline(
            config=config,
            storage=storage,
            adapters=[FakeAdapter([event])],
            actions={},
        )
        pipeline.process_once()

        suppressions = storage.get_suppressions()
        assert len(suppressions) >= 1
        assert "timeout-fp" in suppressions[0].rule_name
