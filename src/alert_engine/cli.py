"""CLI entry-point for the Alert Engine.

Usage::

    alert-engine run          --config config/
    alert-engine check-once   --config config/
    alert-engine backfill-demo --config config/
"""

from __future__ import annotations

import logging
import signal
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import click
import structlog

from alert_engine.actions.jira_action import JiraAction
from alert_engine.actions.teams_action import TeamsAction
from alert_engine.adapters.airflow import AirflowAdapter
from alert_engine.engine.pipeline import AlertPipeline
from alert_engine.models.config import EngineConfig, load_all_config
from alert_engine.models.events import AlertEvent, Severity
from alert_engine.storage.sqlite import SQLiteStorage


def _configure_logging(level: str) -> None:
    """Set up structlog + stdlib logging."""
    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=getattr(logging, level.upper(), logging.INFO),
    )
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.dev.ConsoleRenderer(),
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )


def _build_pipeline(config: EngineConfig) -> AlertPipeline:
    """Wire all components together from config."""
    storage = SQLiteStorage(db_path=config.engine.db_path)
    storage.initialise()

    adapters = []
    if "airflow" in config.engine.enabled_adapters:
        adapters.append(AirflowAdapter(config))

    actions: dict = {}
    if "jira" in config.engine.enabled_actions:
        actions["jira"] = JiraAction(config)
    if "teams" in config.engine.enabled_actions:
        actions["teams"] = TeamsAction(config)

    return AlertPipeline(
        config=config,
        storage=storage,
        adapters=adapters,
        actions=actions,
    )


# ── CLI ──────────────────────────────────────────────────────────────

@click.group()
@click.option(
    "--config",
    "config_dir",
    default="config",
    type=click.Path(exists=True),
    help="Path to the config/ directory with YAML files.",
)
@click.option(
    "--log-level",
    default="INFO",
    type=click.Choice(["DEBUG", "INFO", "WARNING", "ERROR"], case_sensitive=False),
)
@click.pass_context
def main(ctx: click.Context, config_dir: str, log_level: str) -> None:
    """Job Monitoring Alert Engine – config-driven failure triage & routing."""
    _configure_logging(log_level)
    ctx.ensure_object(dict)
    ctx.obj["config"] = load_all_config(config_dir)
    ctx.obj["log_level"] = log_level


@main.command("run")
@click.pass_context
def run_loop(ctx: click.Context) -> None:
    """Start the polling loop (runs until interrupted)."""
    config: EngineConfig = ctx.obj["config"]
    pipeline = _build_pipeline(config)
    interval = config.engine.polling_interval_seconds

    log = structlog.get_logger()
    log.info("engine.starting", interval=interval)

    running = True

    def _handle_signal(signum, frame):  # noqa: ANN001
        nonlocal running
        log.info("engine.shutdown_requested")
        running = False

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    while running:
        try:
            events = pipeline.process_once()
            log.info("engine.cycle.done", processed=len(events))
        except Exception as exc:
            log.error("engine.cycle.error", error=str(exc))
        time.sleep(interval)

    log.info("engine.stopped")


@main.command("check-once")
@click.pass_context
def check_once(ctx: click.Context) -> None:
    """Run a single poll iteration (useful for testing / cron)."""
    config: EngineConfig = ctx.obj["config"]
    pipeline = _build_pipeline(config)

    log = structlog.get_logger()
    events = pipeline.process_once()

    for ev in events:
        log.info(
            "event.result",
            fingerprint=ev.fingerprint,
            job=ev.job_name,
            task=ev.task_name,
            status=ev.status.value,
            action=ev.action.value,
            jira=ev.jira_issue_key or "-",
            teams=ev.teams_notified,
        )

    log.info("check_once.complete", total=len(events))


@main.command("backfill-demo")
@click.pass_context
def backfill_demo(ctx: click.Context) -> None:
    """Seed the database with sample events for reporting demos."""
    config: EngineConfig = ctx.obj["config"]
    storage = SQLiteStorage(db_path=config.engine.db_path)
    storage.initialise()

    log = structlog.get_logger()
    now = datetime.now(timezone.utc)

    samples = [
        AlertEvent(
            event_id=str(uuid.uuid4()),
            source="airflow",
            environment="prod",
            job_name="etl_customer_load",
            task_name="extract_crm",
            run_id="manual__2025-01-15T10:00:00+00:00",
            timestamp=now,
            error_message="ConnectionError: CRM API timeout after 30s",
            error_signature="conn_timeout_crm",
            severity_hint=Severity.MAJOR,
        ),
        AlertEvent(
            event_id=str(uuid.uuid4()),
            source="airflow",
            environment="prod",
            job_name="etl_inventory_sync",
            task_name="load_warehouse",
            run_id="scheduled__2025-01-15T11:00:00+00:00",
            timestamp=now,
            error_message="IntegrityError: duplicate key value violates unique constraint",
            error_signature="dup_key_warehouse",
            severity_hint=Severity.CRITICAL,
        ),
        AlertEvent(
            event_id=str(uuid.uuid4()),
            source="airflow",
            environment="staging",
            job_name="report_daily_sales",
            task_name="generate_pdf",
            run_id="scheduled__2025-01-15T06:00:00+00:00",
            timestamp=now,
            error_message="FileNotFoundError: /tmp/template.html not found",
            error_signature="file_not_found_template",
            severity_hint=Severity.MINOR,
        ),
    ]

    for ev in samples:
        ev.compute_fingerprint()
        storage.save_event(ev)
        log.info("backfill.event", event_id=ev.event_id, job=ev.job_name, fp=ev.fingerprint)

    log.info("backfill.complete", count=len(samples))


if __name__ == "__main__":
    main()
