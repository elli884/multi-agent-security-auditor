"""Scanner agent. Orchestrates all static analysis scanners."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from security_auditor.agents.base import BaseAgent
from security_auditor.models.enums import AgentRole
from security_auditor.models.finding import Finding
from security_auditor.scanners import (
    BanditScanner,
    BaseScanner,
    DependencyScanner,
    JavaPatternScanner,
    PatternScanner,
    QualityScanner,
    SecretScanner,
)
from security_auditor.scanners.utils import iter_source_files


@dataclass
class ScanPayload:
    """Input for the scanner agent."""

    repo_path: Path


@dataclass
class ScanResult:
    """Raw findings produced by all scanners."""

    repo_path: Path
    findings: list[Finding] = field(default_factory=list)
    scanners_used: list[str] = field(default_factory=list)
    files_scanned: int = 0


class ScannerAgent(BaseAgent[ScanPayload, ScanResult]):
    """Runs every registered scanner and aggregates raw findings."""

    def __init__(self, scanners: list[BaseScanner] | None = None) -> None:
        super().__init__(role=AgentRole.SCANNER)
        self._scanners = scanners or [
            SecretScanner(),
            PatternScanner(),
            JavaPatternScanner(),
            QualityScanner(),
            BanditScanner(),
            DependencyScanner(),
        ]

    @property
    def scanners(self) -> list[BaseScanner]:
        return list(self._scanners)

    def run(self, payload: ScanPayload) -> ScanResult:
        findings: list[Finding] = []
        scanners_used: list[str] = []

        for scanner in self._scanners:
            if not scanner.supports(payload.repo_path):
                continue
            scanners_used.append(scanner.name)
            findings.extend(scanner.scan(payload.repo_path))

        files_scanned = len(iter_source_files(payload.repo_path))

        return ScanResult(
            repo_path=payload.repo_path,
            findings=findings,
            scanners_used=scanners_used,
            files_scanned=files_scanned,
        )
