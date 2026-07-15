"""Abstract base class for all security scanners."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from security_auditor.models.finding import Finding


class BaseScanner(ABC):
    """Contract for pluggable static-analysis scanners."""

    def __init__(self, name: str) -> None:
        self._name = name

    @property
    def name(self) -> str:
        return self._name

    @abstractmethod
    def scan(self, repo_path: Path) -> list[Finding]:
        """Run the scanner against a repository path and return findings."""

    def supports(self, repo_path: Path) -> bool:
        """Return True when this scanner can analyze the given repository."""
        return repo_path.exists() and repo_path.is_dir()
