"""Apache Airflow adapter – polls the Airflow REST API for failed DAG runs
and task instances.

Supports Airflow 2.x stable REST API (``/api/v1/``).
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Sequence

import httpx
import structlog

from alert_engine.adapters.base import BaseAdapter
from alert_engine.models.config import EngineConfig
from alert_engine.models.events import AlertEvent, Severity

log = structlog.get_logger()


class AirflowAdapter(BaseAdapter):
    """Polls Airflow for failed DAG runs and task instances."""

    name = "airflow"

    def __init__(
        self,
        config: EngineConfig,
        *,
        http_client: httpx.Client | None = None,
        clock: Any | None = None,
    ) -> None:
        super().__init__(config)
        self._cfg = config.airflow
        self._seen_run_ids: set[str] = set()
        self._clock = clock  # injectable for tests
        self._client = http_client or httpx.Client(
            base_url=self._cfg.base_url.rstrip("/"),
            auth=(self._cfg.username, self._cfg.password),
            verify=self._cfg.verify_ssl,
            timeout=30.0,
        )

    # ── public ───────────────────────────────────────────────────────

    def poll(self) -> Sequence[AlertEvent]:
        now = self._now()
        since = now - timedelta(minutes=self._cfg.lookback_minutes)
        events: list[AlertEvent] = []

        dag_runs = self._fetch_failed_dag_runs(since)
        for run in dag_runs:
            dag_id = run.get("dag_id", "")
            run_id = run.get("dag_run_id", "")

            if not self._matches_dag_filter(dag_id):
                continue

            composite_key = f"{dag_id}::{run_id}"
            if composite_key in self._seen_run_ids:
                continue
            self._seen_run_ids.add(composite_key)

            # Fetch failed task instances for richer data
            tasks = self._fetch_failed_tasks(dag_id, run_id)
            if tasks:
                for task in tasks:
                    events.append(self._task_to_event(run, task))
            else:
                # DAG-level failure without task detail
                events.append(self._dagrun_to_event(run))

        log.info("airflow.poll.complete", event_count=len(events))
        return events

    def healthcheck(self) -> bool:
        try:
            resp = self._client.get("/api/v1/health")
            return resp.status_code == 200
        except httpx.HTTPError:
            return False

    # ── internals ────────────────────────────────────────────────────

    def _now(self) -> datetime:
        if self._clock:
            return self._clock()
        return datetime.now(timezone.utc)

    def _fetch_failed_dag_runs(self, since: datetime) -> list[dict]:
        """GET /api/v1/dags/~/dagRuns with state filter."""
        try:
            resp = self._client.get(
                "/api/v1/dags/~/dagRuns",
                params={
                    "state": ",".join(self._cfg.status_filter),
                    "execution_date_gte": since.isoformat(),
                    "limit": 100,
                    "order_by": "-execution_date",
                },
            )
            resp.raise_for_status()
            return resp.json().get("dag_runs", [])
        except httpx.HTTPError as exc:
            log.error("airflow.fetch_dag_runs.failed", error=str(exc))
            return []

    def _fetch_failed_tasks(self, dag_id: str, run_id: str) -> list[dict]:
        """GET /api/v1/dags/{dag_id}/dagRuns/{run_id}/taskInstances."""
        try:
            resp = self._client.get(
                f"/api/v1/dags/{dag_id}/dagRuns/{run_id}/taskInstances",
                params={"state": "failed"},
            )
            resp.raise_for_status()
            return resp.json().get("task_instances", [])
        except httpx.HTTPError as exc:
            log.warning(
                "airflow.fetch_tasks.failed", dag_id=dag_id, run_id=run_id, error=str(exc)
            )
            return []

    def _matches_dag_filter(self, dag_id: str) -> bool:
        if not self._cfg.dag_filter:
            return True
        return any(re.search(pat, dag_id) for pat in self._cfg.dag_filter)

    # ── normalisation ────────────────────────────────────────────────

    def _error_signature(self, message: str) -> str:
        """Generate a stable hash of the error message (ignores timestamps/ids)."""
        cleaned = re.sub(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", "<TS>", message)
        cleaned = re.sub(r"[0-9a-f]{8,}", "<ID>", cleaned)
        return hashlib.md5(cleaned.encode()).hexdigest()[:12]

    def _task_to_event(self, run: dict, task: dict) -> AlertEvent:
        dag_id = run.get("dag_id", "")
        run_id = run.get("dag_run_id", "")
        task_id = task.get("task_id", "")
        err = self._extract_error(task)
        ts = self._parse_ts(run.get("execution_date"))
        env = self.config.routing.environment_map.get(
            dag_id, self.config.routing.environment_map.get("default", "prod")
        )
        return AlertEvent(
            event_id=str(uuid.uuid4()),
            source=self.name,
            environment=env,
            job_name=dag_id,
            task_name=task_id,
            run_id=run_id,
            timestamp=ts,
            error_message=err,
            error_signature=self._error_signature(err),
            severity_hint=Severity.MAJOR,
            raw_payload={"dag_run": run, "task_instance": task},
        )

    def _dagrun_to_event(self, run: dict) -> AlertEvent:
        dag_id = run.get("dag_id", "")
        run_id = run.get("dag_run_id", "")
        note = run.get("note", "") or "DAG run failed"
        ts = self._parse_ts(run.get("execution_date"))
        env = self.config.routing.environment_map.get(
            dag_id, self.config.routing.environment_map.get("default", "prod")
        )
        return AlertEvent(
            event_id=str(uuid.uuid4()),
            source=self.name,
            environment=env,
            job_name=dag_id,
            task_name="",
            run_id=run_id,
            timestamp=ts,
            error_message=note,
            error_signature=self._error_signature(note),
            severity_hint=Severity.MAJOR,
            raw_payload={"dag_run": run},
        )

    @staticmethod
    def _extract_error(task: dict) -> str:
        """Best-effort extraction of a useful error line."""
        # Airflow 2.x puts rendered info in various places
        for key in ("rendered_map_index", "note", "operator", "pool"):
            pass  # iterate to find useful info
        # Usually the last line of the log is most informative
        # but task instance API doesn't include logs directly.
        # Use the state + duration as a fallback.
        return (
            task.get("note", "")
            or f"Task {task.get('task_id', '?')} failed "
               f"(try {task.get('try_number', '?')}, "
               f"duration={task.get('duration', '?')}s)"
        )

    @staticmethod
    def _parse_ts(raw: str | None) -> datetime:
        if not raw:
            return datetime.now(timezone.utc)
        try:
            return datetime.fromisoformat(raw)
        except (TypeError, ValueError):
            return datetime.now(timezone.utc)
