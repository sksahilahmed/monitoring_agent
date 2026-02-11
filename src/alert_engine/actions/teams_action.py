"""Microsoft Teams action – sends adaptive-card-style notifications via
Incoming Webhook URLs.

Uses the simple ``application/json`` POST with a Markdown message body
compatible with Teams workflow webhooks.
"""

from __future__ import annotations

import re

import httpx
import structlog

from alert_engine.actions.base import BaseAction
from alert_engine.models.config import EngineConfig, TeamsChannelRoute
from alert_engine.models.events import ActionRecord, AlertEvent

log = structlog.get_logger()

# Severity → colour mapping for the accent bar
_COLOUR = {
    "critical": "FF0000",
    "major": "FF8C00",
    "minor": "FFD700",
    "info": "00BFFF",
}


class TeamsAction(BaseAction):
    """Send formatted notifications to Microsoft Teams channels."""

    name = "teams"

    def __init__(
        self,
        config: EngineConfig,
        *,
        http_client: httpx.Client | None = None,
    ) -> None:
        super().__init__(config)
        self._cfg = config.teams
        self._client = http_client or httpx.Client(timeout=15.0)

    # ── public ───────────────────────────────────────────────────────

    def execute(
        self,
        event: AlertEvent,
        *,
        existing_ticket_key: str = "",
    ) -> ActionRecord:
        if not self._cfg.enabled:
            return ActionRecord(
                event_id=event.event_id,
                fingerprint=event.fingerprint,
                action_type="teams",
                detail="teams_disabled",
            )

        channels = self._matching_channels(event)
        if not channels:
            return ActionRecord(
                event_id=event.event_id,
                fingerprint=event.fingerprint,
                action_type="teams",
                detail="no_matching_channel",
            )

        sent_to: list[str] = []
        for ch in channels:
            ok = self._send(event, ch, existing_ticket_key)
            if ok:
                sent_to.append(ch.name)

        event.teams_notified = bool(sent_to)
        return ActionRecord(
            event_id=event.event_id,
            fingerprint=event.fingerprint,
            action_type="teams",
            detail=f"sent:{','.join(sent_to)}" if sent_to else "send_failed",
        )

    # ── internals ────────────────────────────────────────────────────

    def _matching_channels(self, event: AlertEvent) -> list[TeamsChannelRoute]:
        matched: list[TeamsChannelRoute] = []
        for ch in self._cfg.channels:
            if event.severity.value not in ch.severity_filter:
                continue
            if not re.search(ch.dag_pattern, event.job_name):
                continue
            if not ch.webhook_url:
                continue
            matched.append(ch)
        return matched

    def _build_message(
        self,
        event: AlertEvent,
        existing_ticket_key: str,
    ) -> dict:
        """Build an Office 365 connector card payload (Markdown body)."""
        sev = event.severity.value.upper()
        colour = _COLOUR.get(event.severity.value, "808080")
        error_line = (event.error_message or "N/A")[:300]

        sections_md = (
            f"**🔴 Severity**: {sev}  \n"
            f"**Environment**: {event.environment}  \n"
            f"**Job**: {event.job_name}  \n"
        )
        if event.task_name:
            sections_md += f"**Task**: {event.task_name}  \n"
        sections_md += (
            f"**Run ID**: {event.run_id}  \n"
            f"**Timestamp**: {event.timestamp.isoformat()}  \n"
            f"**Fingerprint**: `{event.fingerprint}`  \n"
        )
        if event.owner_team:
            sections_md += f"**Suggested Owner**: {event.owner_team}  \n"
        if existing_ticket_key or event.jira_issue_key:
            key = existing_ticket_key or event.jira_issue_key
            jira_base = self.config.jira.base_url.rstrip("/")
            sections_md += f"**Jira**: [{key}]({jira_base}/browse/{key})  \n"
        if event.runbook_url:
            sections_md += f"**Runbook**: [link]({event.runbook_url})  \n"

        sections_md += f"\n---\n**Error**:\n```\n{error_line}\n```"

        # O365 connector card format (works with Incoming Webhook)
        return {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": colour,
            "summary": f"[{sev}] {event.job_name} failed",
            "sections": [
                {
                    "activityTitle": f"🚨 Job Failure Alert – {event.job_name}",
                    "markdown": True,
                    "text": sections_md,
                }
            ],
        }

    def _send(
        self,
        event: AlertEvent,
        channel: TeamsChannelRoute,
        existing_ticket_key: str,
    ) -> bool:
        payload = self._build_message(event, existing_ticket_key)
        try:
            resp = self._client.post(channel.webhook_url, json=payload)
            resp.raise_for_status()
            log.info("teams.sent", channel=channel.name, fingerprint=event.fingerprint)
            return True
        except httpx.HTTPError as exc:
            log.error(
                "teams.send.failed",
                channel=channel.name,
                error=str(exc),
                fingerprint=event.fingerprint,
            )
            return False
