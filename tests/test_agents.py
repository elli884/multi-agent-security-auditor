"""Tests for the multi-agent pipeline."""

from pathlib import Path

from security_auditor.agents.analyzer_agent import AnalyzerAgent
from security_auditor.agents.fixer_agent import FixerAgent
from security_auditor.agents.orchestrator import AuditOrchestrator
from security_auditor.agents.scanner_agent import ScanPayload, ScannerAgent


def test_scanner_agent_runs_all_scanners(sandbox_path: Path) -> None:
    agent = ScannerAgent()
    result = agent.run(ScanPayload(repo_path=sandbox_path))
    assert result.files_scanned > 0
    assert len(result.scanners_used) >= 3
    assert len(result.findings) > 0


def test_analyzer_agent_deduplicates_and_enriches(sandbox_path: Path) -> None:
    scanner = ScannerAgent()
    analyzer = AnalyzerAgent()
    scan_result = scanner.run(ScanPayload(repo_path=sandbox_path))
    analysis = analyzer.run(scan_result)

    assert len(analysis.findings) <= len(scan_result.findings)
    assert all(f.explanation for f in analysis.findings)
    assert analyzer.compute_risk_score(analysis.findings) > 0


def test_fixer_agent_attaches_suggestions(sandbox_path: Path) -> None:
    scanner = ScannerAgent()
    analyzer = AnalyzerAgent()
    fixer = FixerAgent()

    scan_result = scanner.run(ScanPayload(repo_path=sandbox_path))
    analysis = analyzer.run(scan_result)
    fixer_result = fixer.run(analysis)

    assert all(f.fix_suggestion is not None for f in fixer_result.findings)
    assert all(f.fix_suggestion.summary for f in fixer_result.findings)


def test_orchestrator_full_pipeline(sandbox_path: Path) -> None:
    orchestrator = AuditOrchestrator()
    report = orchestrator.run(sandbox_path)

    assert report.severity_summary.total > 5
    assert report.risk_score > 0
    assert report.agents_pipeline == [
        "ScannerAgent",
        "AnalyzerAgent",
        "FixerAgent",
    ]
    assert "secret_scanner" in report.scanners_used
    assert "java_pattern_scanner" in report.scanners_used
    assert "quality_scanner" in report.scanners_used
    assert "python" in report.metrics.language_summary.languages_detected
    assert "java" in report.metrics.language_summary.languages_detected
    assert report.duration_seconds >= 0
