# Job Monitoring Alert Engine

> **Config-driven framework** that ingests job failures, suppresses non-actionable noise, and routes actionable alerts to **Jira** and **Microsoft Teams** — reducing L1 monitoring effort to near-zero for known patterns.

---

## Architecture Overview

```
┌──────────────┐     ┌─────────────────────────────────────────────────┐
│  Airflow /    │────▶│                 Alert Engine                    │
│  (any source) │     │                                                 │
└──────────────┘     │  ┌─────────┐  ┌──────────┐  ┌──────────────┐   │
                      │  │ Adapter │─▶│ Rules    │─▶│ Dispatcher   │   │
                      │  │ (poll)  │  │ (assess) │  │ (Jira/Teams) │   │
                      │  └─────────┘  └──────────┘  └──────────────┘   │
                      │       │            │               │            │
                      │       ▼            ▼               ▼            │
                      │  ┌──────────────────────────────────────────┐   │
                      │  │           SQLite State Store              │   │
                      │  │  event_log │ suppressed_log │ action_log  │   │
                      │  │  fingerprint_state                        │   │
                      │  └──────────────────────────────────────────┘   │
                      └─────────────────────────────────────────────────┘
```

### Pipeline Stages

| # | Stage | Description |
|---|-------|-------------|
| 1 | **Ingest** | Adapter polls Airflow (or future sources) for failed DAG runs / tasks |
| 2 | **Normalise** | Raw data → `AlertEvent` with stable schema |
| 3 | **Fingerprint** | SHA-256 hash of `source + env + dag + task + error_signature` |
| 4 | **Correlate** | Dedup against `fingerprint_state`; increment counters |
| 5 | **Classify** | Severity → action mapping from `routing.yaml` |
| 6 | **Suppress** | Maintenance windows, false positives, flapping, auto-recovery |
| 7 | **Dispatch** | Create/update Jira issue, send Teams notification |
| 8 | **Persist** | All events + reasons stored for audit & learning |

---

## Quick Start (Docker Compose Demo)

### Prerequisites

- Docker & Docker Compose
- (Optional) Jira API token & Teams webhook URL for live integration

### 1. Clone and start

```bash
git clone <repo-url> && cd Jov_monitoring_alert_engine
docker compose up --build
```

This launches:
- **Airflow** at [http://localhost:8080](http://localhost:8080) (admin / admin)
- **Alert Engine** polling Airflow every 60 seconds

### 2. Trigger failures

The included sample DAG (`demo_failing_pipeline`) runs every 5 minutes with tasks that intentionally fail. Wait ~5 minutes for failures to appear, then watch engine logs:

```bash
docker compose logs -f alert-engine
```

### 3. Check the database

```bash
# Enter the container
docker compose exec alert-engine sh

# Query events
sqlite3 data/alert_engine.db "SELECT event_id, job_name, status, action FROM event_log;"

# Query suppressions
sqlite3 data/alert_engine.db "SELECT rule_name, reason FROM suppressed_log;"
```

---

## Local Development (without Docker)

```bash
# Create a virtual environment
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate

# Install in editable mode with dev dependencies
pip install -e ".[dev]"

# Run a single check (point at a running Airflow instance)
alert-engine check-once --config config/ --log-level DEBUG

# Seed demo data
alert-engine backfill-demo --config config/

# Run the polling loop
alert-engine run --config config/
```

### Run tests

```bash
pytest -v --tb=short
```

---

## Configuration Guide

All behaviour is controlled by YAML files in `config/`. A new project = new config directory.

| File | Purpose |
|------|---------|
| `engine.yaml` | Polling interval, enabled adapters/actions, DB path |
| `airflow.yaml` | Airflow URL, auth, DAG filters, lookback window |
| `routing.yaml` | Severity → action mapping, team ownership, runbooks |
| `suppression.yaml` | Maintenance windows, false-positive patterns, thresholds |
| `jira.yaml` | Jira Cloud URL, auth, project key, issue type, labels |
| `teams.yaml` | Webhook URL(s), channel routing by severity/DAG pattern |

### Configure Jira

1. Generate an API token: https://id.atlassian.com/manage-profile/security/api-tokens
2. Edit `config/jira.yaml`:

```yaml
enabled: true
base_url: https://your-domain.atlassian.net
email: you@company.com
api_token: YOUR_TOKEN
project_key: OPS
issue_type: Bug
```

### Configure Microsoft Teams

1. Create an Incoming Webhook in your Teams channel
2. Edit `config/teams.yaml`:

```yaml
enabled: true
channels:
  - name: ops-alerts
    webhook_url: https://outlook.office.com/webhook/YOUR_URL
    severity_filter: [critical, major]
    dag_pattern: ".*"
```

---

## Suppression Rules

### Maintenance Windows

```yaml
maintenance_windows:
  - name: weekend-batch
    dag_pattern: ".*"
    days: [saturday, sunday]
    start_time: "00:00"
    end_time: "06:00"
    timezone: UTC
```

### Known False Positives

```yaml
false_positives:
  - name: heartbeat-timeout
    signature_pattern: "heartbeat.*timeout"
    dag_pattern: ".*"
```

### Frequency Thresholds (Anti-Flapping)

```yaml
frequency_thresholds:
  - name: default
    max_occurrences: 5
    window_minutes: 30
    dag_pattern: ".*"
```

### Auto-Recovery

```yaml
suppress_auto_recovered: true
```

If Airflow retries succeed, the event is suppressed automatically.

---

## Adding a New Adapter Plugin

Create a new file in `src/alert_engine/adapters/`:

```python
# src/alert_engine/adapters/splunk.py
from alert_engine.adapters.base import BaseAdapter
from alert_engine.models.events import AlertEvent

class SplunkAdapter(BaseAdapter):
    name = "splunk"

    def poll(self) -> list[AlertEvent]:
        # 1. Query Splunk for recent alerts
        # 2. Normalise into AlertEvent objects
        # 3. Return the list
        ...
```

Then register it in `cli.py`'s `_build_pipeline()` and add `splunk` to `engine.yaml`'s `enabled_adapters`.

## Adding a New Action Plugin

Create a new file in `src/alert_engine/actions/`:

```python
# src/alert_engine/actions/servicenow.py
from alert_engine.actions.base import BaseAction
from alert_engine.models.events import ActionRecord, AlertEvent

class ServiceNowAction(BaseAction):
    name = "servicenow"

    def execute(self, event: AlertEvent, *, existing_ticket_key="") -> ActionRecord:
        # 1. Create or update ServiceNow incident
        # 2. Return ActionRecord with details
        ...
```

Register in `cli.py` and enable in `engine.yaml`.

---

## Project Structure

```
├── config/                     # YAML configuration (one per project)
│   ├── engine.yaml
│   ├── airflow.yaml
│   ├── routing.yaml
│   ├── suppression.yaml
│   ├── jira.yaml
│   └── teams.yaml
├── dags/                       # Sample Airflow DAGs for demo
│   └── demo_failing_pipeline.py
├── src/alert_engine/           # Core Python package
│   ├── adapters/               # Source adapters (Airflow, future: Splunk…)
│   │   ├── base.py             #   ABC / Protocol
│   │   └── airflow.py          #   Airflow REST API adapter
│   ├── actions/                # Action plugins (Jira, Teams, future: SNOW…)
│   │   ├── base.py             #   ABC / Protocol
│   │   ├── jira_action.py      #   Jira Cloud REST API
│   │   └── teams_action.py     #   Teams Incoming Webhook
│   ├── rules/                  # Suppression & classification logic
│   │   ├── suppression.py      #   Maintenance, FP, flapping, auto-recovery
│   │   └── classification.py   #   Severity → action mapping
│   ├── storage/                # Persistence layer
│   │   ├── base.py             #   Protocol (swap SQLite for Postgres)
│   │   └── sqlite.py           #   SQLite implementation
│   ├── engine/                 # Orchestrator
│   │   └── pipeline.py         #   Main poll → assess → dispatch loop
│   ├── models/                 # Pydantic domain models
│   │   ├── events.py           #   AlertEvent, SuppressionRecord, etc.
│   │   └── config.py           #   Typed config (loaded from YAML)
│   ├── cli.py                  # Click CLI (run / check-once / backfill-demo)
│   └── __main__.py
├── tests/
│   ├── test_fingerprint.py     # Fingerprint determinism
│   ├── test_rules.py           # Suppression + classification rules
│   └── test_dedup.py           # Deduplication / idempotency
├── docker-compose.yaml         # Airflow + Engine demo
├── Dockerfile
├── pyproject.toml
└── README.md
```

---

## Database Schema

| Table | Purpose |
|-------|---------|
| `event_log` | Every event seen (suppressed or actioned) |
| `suppressed_log` | Why an event was suppressed (rule name + reason) |
| `action_log` | Jira tickets created, Teams notifications sent |
| `fingerprint_state` | Correlation state: counters, open ticket key, timestamps |

---

## Design Principles

- **Config-driven**: New project = new `config/` folder. No code changes.
- **Plugin architecture**: `BaseAdapter` + `BaseAction` ABCs with clear contracts.
- **Testable**: Clock, HTTP clients, and storage are injected. Pure rule functions.
- **Auditable**: Every decision (suppress/action) is persisted with a reason.
- **Idempotent**: Repeated polls never create duplicate tickets.
- **Extensible**: Add Splunk, Dynatrace, Control-M, ServiceNow, email — just implement the interface.

---

## License

MIT
