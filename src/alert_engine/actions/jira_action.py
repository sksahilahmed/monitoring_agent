"""Jira Cloud action – creates or updates issues via the Jira REST API.

Authentication: Basic Auth with ``email:api_token``.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone

import httpx
import structlog

from alert_engine.actions.base import BaseAction
from alert_engine.models.config import EngineConfig
from alert_engine.models.events import ActionRecord, AlertEvent

log = structlog.get_logger()


class JiraAction(BaseAction):
    """Create or update Jira issues for actionable alerts."""

    name = "jira"

    def __init__(
        self,
        config: EngineConfig,
        *,
        http_client: httpx.Client | None = None,
    ) -> None:
        super().__init__(config)
        self._cfg = config.jira
        creds = base64.b64encode(
            f"{self._cfg.email}:{self._cfg.api_token}".encode()
        ).decode()
        self._client = http_client or httpx.Client(
            base_url=self._cfg.base_url.rstrip("/"),
            headers={
                "Authorization": f"Basic {creds}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            timeout=30.0,
        )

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
                action_type="jira",
                detail="jira_disabled",
            )

        if existing_ticket_key:
            return self._add_comment(event, existing_ticket_key)
        else:
            # Search first
            found_key = self._search_existing(event.fingerprint)
            if found_key:
                return self._add_comment(event, found_key)
            return self._create_issue(event)

    # ── internals ────────────────────────────────────────────────────

    def _deterministic_summary(self, event: AlertEvent) -> str:
        """Summary line includes fingerprint for JQL searchability."""
        return (
            f"[Alert Engine] FP:{event.fingerprint} | "
            f"{event.environment.upper()} | {event.job_name}"
            + (f" / {event.task_name}" if event.task_name else "")
        )

    def _build_description(self, event: AlertEvent) -> str:
        lines = [
            f"*Severity*: {event.severity.value.upper()}",
            f"*Environment*: {event.environment}",
            f"*Source*: {event.source}",
            f"*Job*: {event.job_name}",
        ]
        if event.task_name:
            lines.append(f"*Task*: {event.task_name}")
        lines.append(f"*Run ID*: {event.run_id}")
        lines.append(f"*Timestamp*: {event.timestamp.isoformat()}")
        lines.append(f"*Fingerprint*: {event.fingerprint}")
        if event.owner_team:
            lines.append(f"*Owner Team*: {event.owner_team}")
        if event.runbook_url:
            lines.append(f"*Runbook*: {event.runbook_url}")
        lines.append("")
        lines.append(f"h4. Error Message")
        lines.append(f"{{noformat}}{event.error_message}{{noformat}}")
        return "\n".join(lines)

    def _create_issue(self, event: AlertEvent) -> ActionRecord:
        priority = self._cfg.priority_map.get(event.severity.value, "Medium")
        payload = {
            "fields": {
                "project": {"key": self._cfg.project_key},
                "summary": self._deterministic_summary(event),
                "description": self._build_description(event),
                "issuetype": {"name": self._cfg.issue_type},
                "labels": self._cfg.labels,
                "priority": {"name": priority},
            }
        }
        try:
            resp = self._client.post("/rest/api/2/issue", json=payload)
            resp.raise_for_status()
            key = resp.json().get("key", "UNKNOWN")
            log.info("jira.issue.created", key=key, fingerprint=event.fingerprint)
            event.jira_issue_key = key
            return ActionRecord(
                event_id=event.event_id,
                fingerprint=event.fingerprint,
                action_type="jira",
                detail=f"created:{key}",
            )
        except httpx.HTTPError as exc:
            log.error("jira.create.failed", error=str(exc), fingerprint=event.fingerprint)
            return ActionRecord(
                event_id=event.event_id,
                fingerprint=event.fingerprint,
                action_type="jira",
                detail=f"create_failed:{exc}",
            )

    def _add_comment(self, event: AlertEvent, issue_key: str) -> ActionRecord:
        comment = (
            f"🔁 *Recurrence detected* (fingerprint: {event.fingerprint})\n\n"
            f"Run ID: {event.run_id}\n"
            f"Timestamp: {event.timestamp.isoformat()}\n"
            f"Error: {{noformat}}{event.error_message[:500]}{{noformat}}"
        )
        try:
            resp = self._client.post(
                f"/rest/api/2/issue/{issue_key}/comment",
                json={"body": comment},
            )
            resp.raise_for_status()
            log.info("jira.comment.added", key=issue_key, fingerprint=event.fingerprint)
            event.jira_issue_key = issue_key
            return ActionRecord(
                event_id=event.event_id,
                fingerprint=event.fingerprint,
                action_type="jira",
                detail=f"commented:{issue_key}",
            )
        except httpx.HTTPError as exc:
            log.error("jira.comment.failed", key=issue_key, error=str(exc))
            return ActionRecord(
                event_id=event.event_id,
                fingerprint=event.fingerprint,
                action_type="jira",
                detail=f"comment_failed:{issue_key}:{exc}",
            )

    def _search_existing(self, fingerprint: str) -> str | None:
        """Search for an open issue with this fingerprint via JQL."""
        jql = self._cfg.jql_open_filter.format(
            project_key=self._cfg.project_key,
            fingerprint=fingerprint,
        )
        try:
            resp = self._client.get(
                "/rest/api/2/search",
                params={"jql": jql, "maxResults": 1, "fields": "key"},
            )
            resp.raise_for_status()
            issues = resp.json().get("issues", [])
            if issues:
                return issues[0]["key"]
        except httpx.HTTPError as exc:
            log.warning("jira.search.failed", error=str(exc))
        return None
