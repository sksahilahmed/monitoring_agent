"""Sample Airflow DAG that intentionally generates failures for demo purposes.

This DAG runs every 5 minutes and contains:
  - A task that always succeeds (extract)
  - A task that randomly fails ~50% of the time (transform)
  - A task that always fails (load_broken)
  - A task that fails then succeeds on retry (flaky_task)

Drop this file into the Airflow ``dags/`` folder.
"""

from datetime import datetime, timedelta
import random

from airflow import DAG
from airflow.operators.python import PythonOperator


default_args = {
    "owner": "alert-engine-demo",
    "depends_on_past": False,
    "email_on_failure": False,
    "retries": 1,
    "retry_delay": timedelta(seconds=10),
}


def _extract(**ctx):
    """Simulates a successful extraction step."""
    print("Extracting data from source system… OK")


def _transform(**ctx):
    """Randomly fails ~50% of the time to simulate intermittent issues."""
    if random.random() < 0.5:
        raise RuntimeError(
            "TransformError: null value in column 'customer_id' violates not-null constraint"
        )
    print("Transform completed successfully.")


def _load_broken(**ctx):
    """Always fails – simulates a persistent infrastructure problem."""
    raise ConnectionError(
        "ConnectionError: could not connect to warehouse at db.internal:5432 – "
        "Connection refused (errno 111)"
    )


def _flaky_task(**ctx):
    """Fails on first try, succeeds on retry."""
    ti = ctx["ti"]
    if ti.try_number <= 1:
        raise TimeoutError("TimeoutError: upstream API did not respond within 30s")
    print("Flaky task succeeded on retry.")


with DAG(
    dag_id="demo_failing_pipeline",
    default_args=default_args,
    description="Demo DAG that generates intentional failures for the alert engine",
    schedule_interval="*/5 * * * *",
    start_date=datetime(2025, 1, 1),
    catchup=False,
    tags=["alert-engine", "demo"],
) as dag:

    extract = PythonOperator(
        task_id="extract",
        python_callable=_extract,
    )

    transform = PythonOperator(
        task_id="transform",
        python_callable=_transform,
    )

    load_broken = PythonOperator(
        task_id="load_broken",
        python_callable=_load_broken,
        retries=0,  # no retry – always stays failed
    )

    flaky_task = PythonOperator(
        task_id="flaky_task",
        python_callable=_flaky_task,
        retries=2,
        retry_delay=timedelta(seconds=5),
    )

    extract >> [transform, load_broken, flaky_task]


# ── Second DAG: a "known false positive" for suppression demo ────────

with DAG(
    dag_id="test_sensor_check",
    default_args=default_args,
    description="DAG that matches false-positive suppression rules",
    schedule_interval="*/10 * * * *",
    start_date=datetime(2025, 1, 1),
    catchup=False,
    tags=["alert-engine", "demo", "sensor"],
) as dag2:

    def _sensor_fail(**ctx):
        raise TimeoutError("Sensor timed out after 300s waiting for file /data/ready.flag")

    sensor_check = PythonOperator(
        task_id="wait_for_file_sensor",
        python_callable=_sensor_fail,
        retries=0,
    )
