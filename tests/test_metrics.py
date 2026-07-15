"""Tests for extended audit metrics."""

from security_auditor.models.enums import FindingCategory, Severity, SupportedLanguage
from security_auditor.models.finding import Finding
from security_auditor.services.metrics_builder import MetricsBuilder


def test_metrics_builder_computes_language_summary(sandbox_path) -> None:
    from security_auditor.services.audit_service import AuditService

    report = AuditService().audit(sandbox_path)
    metrics = report.metrics

    assert metrics.language_summary.python_files >= 3
    assert metrics.language_summary.java_files >= 2
    assert "python" in metrics.language_summary.languages_detected
    assert "java" in metrics.language_summary.languages_detected
    assert metrics.catalog_patterns_matched > 0
    assert metrics.quality_score < 100.0
    assert metrics.security_findings > 0
    assert metrics.quality_findings > 0


def test_quality_score_decreases_with_smells() -> None:
    builder = MetricsBuilder()
    findings = [
        Finding(
            title="Smell",
            description="d",
            severity=Severity.LOW,
            category=FindingCategory.CODE_SMELL,
            file_path="a.py",
            line_number=1,
            code_snippet="",
            source_scanner="quality_scanner",
            confidence=0.9,
            language=SupportedLanguage.PYTHON,
        )
    ]
    score = builder.compute_quality_score(findings)
    assert score < 100.0
