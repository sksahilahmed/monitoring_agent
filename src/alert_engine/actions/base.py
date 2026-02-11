"""Abstract action interface.

An *action* takes an assessed :class:`AlertEvent` and performs an
external side-effect (create ticket, send notification, etc.).
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from alert_engine.models.config import EngineConfig
from alert_engine.models.events import ActionRecord, AlertEvent


class BaseAction(ABC):
    """Contract every action plugin must satisfy."""

    name: str = "base"

    def __init__(self, config: EngineConfig) -> None:
        self.config = config

    @abstractmethod
    def execute(self, event: AlertEvent, *, existing_ticket_key: str = "") -> ActionRecord:
        """Perform the action and return a record of what was done.

        Parameters
        ----------
        event:
            The fully-assessed event to act on.
        existing_ticket_key:
            If a ticket already exists for this fingerprint, pass its key
            so the action can *update* instead of *create*.
        """
        ...

    def healthcheck(self) -> bool:
        """Optional connectivity check."""
        return True
