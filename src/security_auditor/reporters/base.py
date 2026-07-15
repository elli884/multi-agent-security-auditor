"""Abstract base class for audit report exporters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from security_auditor.models.report import AuditReport


class BaseReporter(ABC):
    """Contract for rendering audit reports to various formats."""

    def __init__(self, name: str) -> None:
        self._name = name

    @property
    def name(self) -> str:
        return self._name

    @abstractmethod
    def render(self, report: AuditReport) -> str:
        """Render the report as a string in the target format."""

    def write(self, report: AuditReport, output_path: Path) -> Path:
        """Render and persist the report to disk."""
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(self.render(report), encoding="utf-8")
        return output_path
