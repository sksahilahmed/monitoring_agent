"""Classification rules – determine severity and action for each event.

Uses the routing configuration to map severity → action kind and to
enrich events with team ownership and runbook links.
"""

from __future__ import annotations

import re

from alert_engine.models.config import RoutingSettings
from alert_engine.models.events import ActionKind, AlertEvent, Severity


def classify_event(event: AlertEvent, routing: RoutingSettings) -> AlertEvent:
    """Mutates *event* in-place: sets severity, action, owner_team, runbook_url."""

    # ── Severity (keep adapter hint unless overridden) ───────────────
    event.severity = event.severity_hint

    # ── Action from severity → action map ────────────────────────────
    action_str = routing.severity_actions.get(event.severity.value, "ticket+notify")
    try:
        event.action = ActionKind(action_str)
    except ValueError:
        event.action = ActionKind.TICKET_AND_NOTIFY

    # ── Team / Runbook enrichment ────────────────────────────────────
    for mapping in routing.team_mappings:
        if re.search(mapping.pattern, event.job_name):
            event.owner_team = mapping.team
            if mapping.runbook_url:
                event.runbook_url = mapping.runbook_url
            break  # first match wins

    return event
