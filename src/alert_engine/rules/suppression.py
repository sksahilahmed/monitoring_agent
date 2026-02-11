"""Suppression rule evaluators.

Each evaluator receives an :class:`AlertEvent` and optional context
(fingerprint state, clock) and returns either ``None`` (no suppression)
or a :class:`SuppressionRecord` explaining why the event was suppressed.

All evaluators are **pure functions** of their inputs – no side-effects.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Callable

import structlog
from dateutil import tz as dateutil_tz

from alert_engine.models.config import (
    FalsePositiveRule,
    FrequencyThreshold,
    MaintenanceWindow,
    SuppressionSettings,
)
from alert_engine.models.events import AlertEvent, FingerprintState, SuppressionRecord

log = structlog.get_logger()

# Type alias for a suppression evaluator function
SuppressionEvaluator = Callable[
    [AlertEvent, FingerprintState | None, Callable[[], datetime]],
    SuppressionRecord | None,
]


# ── Maintenance Window ───────────────────────────────────────────────

def _is_in_maintenance_window(
    event: AlertEvent,
    window: MaintenanceWindow,
    now: datetime,
) -> bool:
    """Check if *now* falls inside the given maintenance window."""
    # Resolve timezone
    event_tz = dateutil_tz.gettz(window.timezone) or dateutil_tz.UTC
    local_now = now.astimezone(event_tz)

    # Check day-of-week
    day_name = local_now.strftime("%A").lower()
    if day_name not in [d.lower() for d in window.days]:
        return False

    # Check time range
    start_parts = window.start_time.split(":")
    end_parts = window.end_time.split(":")
    start = local_now.replace(
        hour=int(start_parts[0]), minute=int(start_parts[1]), second=0, microsecond=0
    )
    end = local_now.replace(
        hour=int(end_parts[0]), minute=int(end_parts[1]), second=0, microsecond=0
    )
    # Handle overnight windows (e.g. 22:00 → 06:00)
    if end <= start:
        return local_now >= start or local_now <= end
    return start <= local_now <= end


def evaluate_maintenance_windows(
    event: AlertEvent,
    windows: list[MaintenanceWindow],
    clock: Callable[[], datetime],
) -> SuppressionRecord | None:
    """Suppress if the event falls within any configured maintenance window."""
    now = clock()
    for w in windows:
        if not re.search(w.dag_pattern, event.job_name):
            continue
        if _is_in_maintenance_window(event, w, now):
            return SuppressionRecord(
                event_id=event.event_id,
                fingerprint=event.fingerprint,
                rule_name=f"maintenance_window:{w.name}",
                reason=(
                    f"Event suppressed: falls inside maintenance window "
                    f"'{w.name}' ({w.days} {w.start_time}–{w.end_time} {w.timezone})"
                ),
            )
    return None


# ── False Positive Signature ─────────────────────────────────────────

def evaluate_false_positives(
    event: AlertEvent,
    rules: list[FalsePositiveRule],
) -> SuppressionRecord | None:
    """Suppress if the error signature matches a known false-positive pattern."""
    for rule in rules:
        if not re.search(rule.dag_pattern, event.job_name):
            continue
        if re.search(rule.signature_pattern, event.error_message, re.IGNORECASE):
            return SuppressionRecord(
                event_id=event.event_id,
                fingerprint=event.fingerprint,
                rule_name=f"false_positive:{rule.name}",
                reason=(
                    f"Known false positive matched by rule '{rule.name}' "
                    f"(pattern: {rule.signature_pattern})"
                ),
            )
    return None


# ── Frequency / Flapping Threshold ──────────────────────────────────

def evaluate_frequency_threshold(
    event: AlertEvent,
    thresholds: list[FrequencyThreshold],
    fp_state: FingerprintState | None,
    clock: Callable[[], datetime],
) -> SuppressionRecord | None:
    """Suppress if the same fingerprint has exceeded the occurrence threshold
    within the configured time window (flapping / noise suppression)."""
    if fp_state is None:
        return None

    now = clock()
    for th in thresholds:
        if not re.search(th.dag_pattern, event.job_name):
            continue
        from datetime import timedelta

        window_start = now - timedelta(minutes=th.window_minutes)
        if fp_state.last_seen >= window_start and fp_state.occurrence_count >= th.max_occurrences:
            return SuppressionRecord(
                event_id=event.event_id,
                fingerprint=event.fingerprint,
                rule_name=f"frequency_threshold:{th.name}",
                reason=(
                    f"Flapping suppression: fingerprint {event.fingerprint} seen "
                    f"{fp_state.occurrence_count} times in last {th.window_minutes} min "
                    f"(threshold: {th.max_occurrences})"
                ),
            )
    return None


# ── Auto-Recovery ────────────────────────────────────────────────────

def evaluate_auto_recovery(
    event: AlertEvent,
) -> SuppressionRecord | None:
    """Suppress if the raw payload indicates the DAG run later succeeded
    (Airflow retry eventually passed)."""
    raw = event.raw_payload
    dag_run = raw.get("dag_run", {})

    # If the overall dag_run state is 'success' it was a transient failure
    if dag_run.get("state") == "success":
        return SuppressionRecord(
            event_id=event.event_id,
            fingerprint=event.fingerprint,
            rule_name="auto_recovery",
            reason="Auto-recovered: DAG run state is now 'success' after retries",
        )

    # If the task try_number > 1 and state is 'success' somewhere, suppress
    task = raw.get("task_instance", {})
    if task.get("state") == "success":
        return SuppressionRecord(
            event_id=event.event_id,
            fingerprint=event.fingerprint,
            rule_name="auto_recovery",
            reason=(
                f"Auto-recovered: task '{task.get('task_id', '?')}' "
                f"succeeded on try #{task.get('try_number', '?')}"
            ),
        )
    return None


# ── Composite evaluator ─────────────────────────────────────────────

def run_suppression_rules(
    event: AlertEvent,
    settings: SuppressionSettings,
    fp_state: FingerprintState | None,
    clock: Callable[[], datetime] | None = None,
) -> SuppressionRecord | None:
    """Run all suppression rules in priority order; return the first match."""
    _clock = clock or (lambda: datetime.now(timezone.utc))

    # 1. Maintenance windows (highest priority)
    result = evaluate_maintenance_windows(event, settings.maintenance_windows, _clock)
    if result:
        return result

    # 2. Auto-recovery
    if settings.suppress_auto_recovered:
        result = evaluate_auto_recovery(event)
        if result:
            return result

    # 3. Known false positives
    result = evaluate_false_positives(event, settings.false_positives)
    if result:
        return result

    # 4. Frequency thresholds (flapping)
    result = evaluate_frequency_threshold(event, settings.frequency_thresholds, fp_state, _clock)
    if result:
        return result

    return None
