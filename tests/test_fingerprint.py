"""Tests for fingerprint generation.

Verifies:
  - Deterministic: same inputs → same fingerprint.
  - Distinct: different inputs → different fingerprint.
  - Case-insensitive and whitespace-trimmed.
  - Fingerprint is a 16-char hex string.
"""

from alert_engine.models.events import AlertEvent


def _make_event(**overrides) -> AlertEvent:
    defaults = dict(
        source="airflow",
        environment="prod",
        job_name="etl_customer_load",
        task_name="extract_crm",
        error_signature="conn_timeout",
    )
    defaults.update(overrides)
    return AlertEvent(**defaults)


class TestFingerprintGeneration:
    """Fingerprint determinism and uniqueness."""

    def test_same_inputs_produce_same_fingerprint(self):
        e1 = _make_event()
        e2 = _make_event()
        assert e1.compute_fingerprint() == e2.compute_fingerprint()

    def test_different_job_produces_different_fingerprint(self):
        e1 = _make_event(job_name="etl_customer_load")
        e2 = _make_event(job_name="etl_inventory_sync")
        assert e1.compute_fingerprint() != e2.compute_fingerprint()

    def test_different_env_produces_different_fingerprint(self):
        e1 = _make_event(environment="prod")
        e2 = _make_event(environment="staging")
        assert e1.compute_fingerprint() != e2.compute_fingerprint()

    def test_different_task_produces_different_fingerprint(self):
        e1 = _make_event(task_name="extract_crm")
        e2 = _make_event(task_name="load_warehouse")
        assert e1.compute_fingerprint() != e2.compute_fingerprint()

    def test_different_signature_produces_different_fingerprint(self):
        e1 = _make_event(error_signature="conn_timeout")
        e2 = _make_event(error_signature="dup_key_error")
        assert e1.compute_fingerprint() != e2.compute_fingerprint()

    def test_case_insensitive(self):
        e1 = _make_event(job_name="ETL_Customer_Load")
        e2 = _make_event(job_name="etl_customer_load")
        assert e1.compute_fingerprint() == e2.compute_fingerprint()

    def test_whitespace_trimmed(self):
        e1 = _make_event(job_name="  etl_customer_load  ")
        e2 = _make_event(job_name="etl_customer_load")
        assert e1.compute_fingerprint() == e2.compute_fingerprint()

    def test_fingerprint_is_16_char_hex(self):
        e = _make_event()
        fp = e.compute_fingerprint()
        assert len(fp) == 16
        assert all(c in "0123456789abcdef" for c in fp)

    def test_fingerprint_stored_on_event(self):
        e = _make_event()
        fp = e.compute_fingerprint()
        assert e.fingerprint == fp
