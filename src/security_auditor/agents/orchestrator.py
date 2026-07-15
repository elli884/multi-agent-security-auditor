"""Orchestrator. Coordinates the audit pipeline."""

from __future__ import annotations

import time
from pathlib import Path

from security_auditor.agents.analyzer_agent import AnalyzerAgent
from security_auditor.agents.base import BaseAgent
from security_auditor.agents.fixer_agent import FixerAgent
from security_auditor.agents.scanner_agent import ScanPayload, ScannerAgent
from security_auditor.models.enums import AgentRole
from security_auditor.models.report import AuditReport, SeveritySummary
from security_auditor.services.metrics_builder import MetricsBuilder


class AuditOrchestrator(BaseAgent[Path, AuditReport]):
    """Runs Scanner -> Analyzer -> Fixer and produces a final audit report."""

    def __init__(
        self,
        scanner_agent: ScannerAgent | None = None,
        analyzer_agent: AnalyzerAgent | None = None,
        fixer_agent: FixerAgent | None = None,
    ) -> None:
        super().__init__(role=AgentRole.ORCHESTRATOR)
        self._scanner = scanner_agent or ScannerAgent()
        self._analyzer = analyzer_agent or AnalyzerAgent()
        self._fixer = fixer_agent or FixerAgent()
        self._metrics_builder = MetricsBuilder()

    @property
    def pipeline(self) -> list[str]:
        return [
            self._scanner.name,
            self._analyzer.name,
            self._fixer.name,
        ]

    def run(self, repo_path: Path) -> AuditReport:
        if not repo_path.exists():
            raise FileNotFoundError(f"Repository path does not exist: {repo_path}")
        if not repo_path.is_dir():
            raise NotADirectoryError(f"Expected a directory, got: {repo_path}")

        started = time.perf_counter()

        scan_result = self._scanner.run(ScanPayload(repo_path=repo_path.resolve()))
        analysis = self._analyzer.run(scan_result)
        fixer_result = self._fixer.run(analysis)

        duration = time.perf_counter() - started
        risk_score = self._analyzer.compute_risk_score(fixer_result.findings)
        metrics = self._metrics_builder.build(
            fixer_result.findings,
            str(repo_path.resolve()),
            risk_score,
        )

        return AuditReport(
            repo_path=str(repo_path.resolve()),
            findings=fixer_result.findings,
            severity_summary=SeveritySummary.from_findings(fixer_result.findings),
            metrics=metrics,
            files_scanned=scan_result.files_scanned,
            scanners_used=scan_result.scanners_used,
            agents_pipeline=self.pipeline,
            duration_seconds=round(duration, 3),
            metadata={
                "deduplicated_findings": str(analysis.deduplicated_count),
                "pipeline": "scanner->analyzer->fixer",
                "languages": ",".join(metrics.language_summary.languages_detected),
                "catalog_patterns_matched": str(metrics.catalog_patterns_matched),
            },
        )
