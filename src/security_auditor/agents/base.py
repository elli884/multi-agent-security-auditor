"""Abstract base class for pipeline agents."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Generic, TypeVar

from security_auditor.models.enums import AgentRole

InputT = TypeVar("InputT")
OutputT = TypeVar("OutputT")


class BaseAgent(ABC, Generic[InputT, OutputT]):
    """Contract for agents in the audit pipeline."""

    def __init__(self, role: AgentRole) -> None:
        self._role = role

    @property
    def role(self) -> AgentRole:
        return self._role

    @property
    def name(self) -> str:
        return self.__class__.__name__

    @abstractmethod
    def run(self, payload: InputT) -> OutputT:
        """Execute the agent's responsibility on the given payload."""
