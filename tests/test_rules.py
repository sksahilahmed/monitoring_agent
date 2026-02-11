"""Tests for suppression and classification rules.

Covers:
  - Maintenance window suppression
  - False positive suppression
  - Frequency threshold (flapping) suppression
  - Auto-recovery suppression
  - Classification severity→action mapping
"""

from datetime import datetime, timedelta, timezone

import pytest

from alert_engine.models.config import (
    FalsePositiveRule,
    FrequencyThreshold,
    MaintenanceWindow,
    RoutingSettings,
    SuppressionSettings,
    TeamMapping,
)
from alert_engine.models.events import (
    ActionKind,
    AlertEvent,
    FingerprintState,
    Severity,
)
from alert_engine.rules.classification import classify_event
from alert_engine.rules.suppression import (
    evaluate_auto_recovery,
    evaluate_false_positives,
    evaluate_frequency_threshold,
    evaluate_maintenance_windows,
    run_suppression_rules,
)


def _make_event(**overrides) -> AlertEvent:
    defaults = dict(
        event_id="evt-001",
        source="airflow",
        environment="prod",
        job_name="etl_customer_load",
        task_name="extract_crm",
        error_message="ConnectionError: timeout",
        error_signature="conn_timeout",
        fingerprint="abc123",
    )
    defaults.update(overrides)
    return AlertEvent(**defaults)


# ── Maintenance Window Tests ─────────────────────────────────────────

class TestMaintenanceWindowSuppression:
    def test_suppressed_during_window(self):
        window = MaintenanceWindow(
            name="weekend",
            dag_pattern=".*",
            days=["saturday"],
            start_time="00:00",
            end_time="06:00",
            timezone="UTC",
        )
        # Saturday 03:00 UTC
        clock = lambda: datetime(2025, 1, 4, 3, 0, tzinfo=timezone.utc)
        event = _make_event()
        result = evaluate_maintenance_windows(event, [window], clock)
        assert result is not None
        assert "maintenance_window" in result.rule_name
        assert "weekend" in result.reason

    def test_not_suppressed_outside_window(self):
        window = MaintenanceWindow(
            name="weekend",
            dag_pattern=".*",
            days=["saturday"],
            start_time="00:00",
            end_time="06:00",
            timezone="UTC",
        )
        # Monday 10:00 UTC
        clock = lambda: datetime(2025, 1, 6, 10, 0, tzinfo=timezone.utc)
        event = _make_event()
        result = evaluate_maintenance_windows(event, [window], clock)
        assert result is None

    def test_dag_pattern_filter(self):
        window = MaintenanceWindow(
            name="etl-only",
            dag_pattern="^etl_.*",
            days=["saturday"],
            start_time="00:00",
            end_time="06:00",
            timezone="UTC",
        )
        clock = lambda: datetime(2025, 1, 4, 3, 0, tzinfo=timezone.utc)
        # Non-matching DAG
        event = _make_event(job_name="report_daily_sales")
        result = evaluate_maintenance_windows(event, [window], clock)
        assert result is None

        # Matching DAG
        event2 = _make_event(job_name="etl_customer_load")
        result2 = evaluate_maintenance_windows(event2, [window], clock)
        assert result2 is not None


# ── False Positive Tests ─────────────────────────────────────────────

class TestFalsePositiveSuppression:
    def test_matching_signature_suppressed(self):
        rule = FalsePositiveRule(
            name="heartbeat-timeout",
            signature_pattern="heartbeat.*timeout",
            dag_pattern=".*",
        )
        event = _make_event(error_message="Worker heartbeat timeout detected")
        result = evaluate_false_positives(event, [rule])
        assert result is not None
        assert "false_positive" in result.rule_name

    def test_non_matching_signature_not_suppressed(self):
        rule = FalsePositiveRule(
            name="heartbeat-timeout",
            signature_pattern="heartbeat.*timeout",
            dag_pattern=".*",
        )
        event = _make_event(error_message="Database connection refused")
        result = evaluate_false_positives(event, [rule])
        assert result is None

    def test_dag_pattern_filter(self):
        rule = FalsePositiveRule(
            name="test-only",
            signature_pattern=".*",
            dag_pattern="^test_.*",
        )
        event = _make_event(job_name="etl_load", error_message="any error")
        result = evaluate_false_positives(event, [rule])
        assert result is None

        event2 = _make_event(job_name="test_something", error_message="any error")
        result2 = evaluate_false_positives(event2, [rule])
        assert result2 is not None


# ── Frequency Threshold Tests ────────────────────────────────────────

class TestFrequencyThresholdSuppression:
    def test_under_threshold_not_suppressed(self):
        threshold = FrequencyThreshold(
            name="default", max_occurrences=5, window_minutes=30
        )
        now = datetime(2025, 1, 15, 10, 0, tzinfo=timezone.utc)
        fp_state = FingerprintState(
            fingerprint="abc123",
            last_seen=now - timedelta(minutes=5),
            occurrence_count=3,
        )
        event = _make_event()
        result = evaluate_frequency_threshold(
            event, [threshold], fp_state, lambda: now
        )
        assert result is None

    def test_over_threshold_suppressed(self):
        threshold = FrequencyThreshold(
            name="default", max_occurrences=5, window_minutes=30
        )
        now = datetime(2025, 1, 15, 10, 0, tzinfo=timezone.utc)
        fp_state = FingerprintState(
            fingerprint="abc123",
            last_seen=now - timedelta(minutes=5),
            occurrence_count=6,
        )
        event = _make_event()
        result = evaluate_frequency_threshold(
            event, [threshold], fp_state, lambda: now
        )
        assert result is not None
        assert "frequency_threshold" in result.rule_name
        assert "6" in result.reason

    def test_no_state_not_suppressed(self):
        threshold = FrequencyThreshold(
            name="default", max_occurrences=5, window_minutes=30
        )
        event = _make_event()
        result = evaluate_frequency_threshold(
            event, [threshold], None, lambda: datetime.now(timezone.utc)
        )
        assert result is None


# ── Auto-Recovery Tests ──────────────────────────────────────────────

class TestAutoRecoverySuppression:
    def test_dag_run_recovered(self):
        event = _make_event(
            raw_payload={"dag_run": {"state": "success"}}
        )
        result = evaluate_auto_recovery(event)
        assert result is not None
        assert "auto_recovery" in result.rule_name

    def test_task_recovered(self):
        event = _make_event(
            raw_payload={
                "dag_run": {"state": "failed"},
                "task_instance": {"state": "success", "task_id": "t1", "try_number": 2},
            }
        )
        result = evaluate_auto_recovery(event)
        assert result is not None

    def test_still_failed_not_suppressed(self):
        event = _make_event(
            raw_payload={
                "dag_run": {"state": "failed"},
                "task_instance": {"state": "failed"},
            }
        )
        result = evaluate_auto_recovery(event)
        assert result is None


# ── Composite Suppression ────────────────────────────────────────────

class TestCompositeSuppression:
    def test_maintenance_takes_priority(self):
        """Maintenance window should be checked first."""
        settings = SuppressionSettings(
            maintenance_windows=[
                MaintenanceWindow(
                    name="weekend",
                    dag_pattern=".*",
                    days=["saturday"],
                    start_time="00:00",
                    end_time="06:00",
                    timezone="UTC",
                )
            ],
            false_positives=[
                FalsePositiveRule(
                    name="catch-all",
                    signature_pattern=".*",
                )
            ],
        )
        clock = lambda: datetime(2025, 1, 4, 3, 0, tzinfo=timezone.utc)
        event = _make_event()
        result = run_suppression_rules(event, settings, None, clock)
        assert result is not None
        assert "maintenance_window" in result.rule_name

    def test_no_rules_matched(self):
        settings = SuppressionSettings()
        event = _make_event()
        result = run_suppression_rules(event, settings, None)
        assert result is None


# ── Classification Tests ─────────────────────────────────────────────

class TestClassification:
    def test_severity_to_action_mapping(self):
        routing = RoutingSettings(
            severity_actions={
                "info": "suppress",
                "minor": "notify",
                "major": "ticket+notify",
                "critical": "ticket+notify",
            }
        )
        event = _make_event(severity_hint=Severity.CRITICAL)
        result = classify_event(event, routing)
        assert result.severity == Severity.CRITICAL
        assert result.action == ActionKind.TICKET_AND_NOTIFY

    def test_minor_maps_to_notify(self):
        routing = RoutingSettings()
        event = _make_event(severity_hint=Severity.MINOR)
        result = classify_event(event, routing)
        assert result.action == ActionKind.NOTIFY

    def test_team_mapping(self):
        routing = RoutingSettings(
            team_mappings=[
                TeamMapping(
                    pattern="^etl_customer.*",
                    team="data-engineering",
                    runbook_url="https://wiki/etl",
                ),
                TeamMapping(pattern=".*", team="platform-ops"),
            ]
        )
        event = _make_event(job_name="etl_customer_load")
        result = classify_event(event, routing)
        assert result.owner_team == "data-engineering"
        assert result.runbook_url == "https://wiki/etl"

    def test_fallback_team(self):
        routing = RoutingSettings(
            team_mappings=[
                TeamMapping(
                    pattern="^etl_customer.*",
                    team="data-engineering",
                ),
                TeamMapping(pattern=".*", team="platform-ops"),
            ]
        )
        event = _make_event(job_name="report_daily_sales")
        result = classify_event(event, routing)
        assert result.owner_team == "platform-ops"
