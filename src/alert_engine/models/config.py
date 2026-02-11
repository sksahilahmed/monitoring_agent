"""Typed configuration models – loaded from YAML files under ``config/``.

Each YAML file maps to one Pydantic *Settings* model.  The
:func:`load_all_config` helper reads a directory and returns a
fully-validated :class:`EngineConfig` bundle.
"""

from __future__ import annotations

import re
from datetime import time
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


# ── Low-level helpers ────────────────────────────────────────────────

def _load_yaml(path: Path) -> dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


# ── Engine (top-level) ───────────────────────────────────────────────

class EngineSettings(BaseModel):
    polling_interval_seconds: int = 60
    enabled_adapters: list[str] = Field(default_factory=lambda: ["airflow"])
    enabled_actions: list[str] = Field(default_factory=lambda: ["jira", "teams"])
    log_level: str = "INFO"
    db_path: str = "data/alert_engine.db"


# ── Airflow Adapter ─────────────────────────────────────────────────

class AirflowSettings(BaseModel):
    base_url: str = "http://localhost:8080"
    username: str = "admin"
    password: str = "admin"
    dag_filter: list[str] = Field(default_factory=list, description="Regex patterns; empty = all")
    status_filter: list[str] = Field(default_factory=lambda: ["failed"])
    lookback_minutes: int = 30
    verify_ssl: bool = False


# ── Routing / Severity Mapping ───────────────────────────────────────

class TeamMapping(BaseModel):
    pattern: str = ".*"
    team: str = "platform-ops"
    runbook_url: str = ""


class RoutingSettings(BaseModel):
    severity_actions: dict[str, str] = Field(
        default_factory=lambda: {
            "info": "suppress",
            "minor": "notify",
            "major": "ticket+notify",
            "critical": "ticket+notify",
        }
    )
    team_mappings: list[TeamMapping] = Field(default_factory=list)
    environment_map: dict[str, str] = Field(
        default_factory=lambda: {"default": "prod"}
    )


# ── Suppression Rules ───────────────────────────────────────────────

class MaintenanceWindow(BaseModel):
    name: str = "generic-window"
    dag_pattern: str = ".*"
    days: list[str] = Field(default_factory=lambda: ["saturday", "sunday"])
    start_time: str = "00:00"
    end_time: str = "06:00"
    timezone: str = "UTC"


class FalsePositiveRule(BaseModel):
    name: str
    signature_pattern: str
    dag_pattern: str = ".*"


class FrequencyThreshold(BaseModel):
    name: str = "default-threshold"
    max_occurrences: int = 5
    window_minutes: int = 30
    dag_pattern: str = ".*"


class SuppressionSettings(BaseModel):
    maintenance_windows: list[MaintenanceWindow] = Field(default_factory=list)
    false_positives: list[FalsePositiveRule] = Field(default_factory=list)
    frequency_thresholds: list[FrequencyThreshold] = Field(default_factory=list)
    suppress_auto_recovered: bool = True


# ── Jira ─────────────────────────────────────────────────────────────

class JiraSettings(BaseModel):
    enabled: bool = True
    base_url: str = "https://your-domain.atlassian.net"
    email: str = ""
    api_token: str = ""
    project_key: str = "OPS"
    issue_type: str = "Bug"
    labels: list[str] = Field(default_factory=lambda: ["alert-engine", "auto-created"])
    priority_map: dict[str, str] = Field(
        default_factory=lambda: {
            "critical": "Highest",
            "major": "High",
            "minor": "Medium",
            "info": "Low",
        }
    )
    jql_open_filter: str = (
        'project = "{project_key}" AND labels = "alert-engine" '
        'AND summary ~ "FP:{fingerprint}" AND statusCategory != Done'
    )


# ── Teams ────────────────────────────────────────────────────────────

class TeamsChannelRoute(BaseModel):
    name: str = "default"
    webhook_url: str = ""
    severity_filter: list[str] = Field(
        default_factory=lambda: ["minor", "major", "critical"]
    )
    dag_pattern: str = ".*"


class TeamsSettings(BaseModel):
    enabled: bool = True
    channels: list[TeamsChannelRoute] = Field(default_factory=list)


# ── Aggregate Config ─────────────────────────────────────────────────

class EngineConfig(BaseModel):
    """All configuration sections bundled together."""
    engine: EngineSettings = Field(default_factory=EngineSettings)
    airflow: AirflowSettings = Field(default_factory=AirflowSettings)
    routing: RoutingSettings = Field(default_factory=RoutingSettings)
    suppression: SuppressionSettings = Field(default_factory=SuppressionSettings)
    jira: JiraSettings = Field(default_factory=JiraSettings)
    teams: TeamsSettings = Field(default_factory=TeamsSettings)


def load_all_config(config_dir: str | Path) -> EngineConfig:
    """Read all YAML files from *config_dir* and return a validated config."""
    d = Path(config_dir)
    sections: dict[str, Any] = {}
    mapping = {
        "engine": EngineSettings,
        "airflow": AirflowSettings,
        "routing": RoutingSettings,
        "suppression": SuppressionSettings,
        "jira": JiraSettings,
        "teams": TeamsSettings,
    }
    for name, model_cls in mapping.items():
        path = d / f"{name}.yaml"
        if path.exists():
            sections[name] = model_cls(**_load_yaml(path))
        else:
            sections[name] = model_cls()
    return EngineConfig(**sections)
