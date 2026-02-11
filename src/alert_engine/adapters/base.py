"""Abstract adapter interface.

An *adapter* polls a job-scheduling platform and emits normalised
:class:`~alert_engine.models.events.AlertEvent` objects.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Sequence

from alert_engine.models.config import EngineConfig
from alert_engine.models.events import AlertEvent


class BaseAdapter(ABC):
    """Contract every source adapter must satisfy."""

    name: str = "base"

    def __init__(self, config: EngineConfig) -> None:
        self.config = config

    @abstractmethod
    def poll(self) -> Sequence[AlertEvent]:
        """Return new failure events since last poll.

        Implementations are expected to be **idempotent** – re-polling
        within the lookback window must not re-emit events that have
        already been returned (use ``run_id`` / ``event_id`` tracking).
        """
        ...

    def healthcheck(self) -> bool:
        """Optional connectivity check."""
        return True
