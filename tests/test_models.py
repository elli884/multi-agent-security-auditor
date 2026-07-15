"""Tests for domain models."""

from security_auditor.models.enums import FindingCategory, Severity
from security_auditor.models.finding import Finding, FixSuggestion
from security_auditor.models.report import AuditReport, SeveritySummary


def test_finding_fingerprint_is_stable() -> None:
    finding = Finding(
        title="Test",
        description="desc",
        severity=Severity.HIGH,
        category=FindingCategory.INJECTION,
        file_path="app.py",
        line_number=10,
        code_snippet="x = 1",
        source_scanner="test",
    )
    assert finding.fingerprint is not None
    assert len(finding.fingerprint) == 16


def test_finding_enrich_and_with_fix() -> None:
    finding = Finding(
        title="Test",
        description="desc",
        severity=Severity.HIGH,
        category=FindingCategory.INJECTION,
        file_path="app.py",
        line_number=10,
        code_snippet="x = 1",
        source_scanner="test",
    )
    enriched = finding.enrich("explanation")
    assert enriched.explanation == "explanation"

    fix = FixSuggestion(summary="fix it")
    fixed = finding.with_fix(fix)
    assert fixed.fix_suggestion is not None
    assert fixed.fix_suggestion.summary == "fix it"


def test_severity_summary_from_findings() -> None:
    findings = [
        Finding(
            title="A",
            description="d",
            severity=Severity.CRITICAL,
            category=FindingCategory.SECRET_EXPOSURE,
            file_path="a.py",
            line_number=1,
            code_snippet="",
            source_scanner="s",
        ),
        Finding(
            title="B",
            description="d",
            severity=Severity.HIGH,
            category=FindingCategory.INJECTION,
            file_path="b.py",
            line_number=2,
            code_snippet="",
            source_scanner="s",
        ),
    ]
    summary = SeveritySummary.from_findings(findings)
    assert summary.critical == 1
    assert summary.high == 1
    assert summary.total == 2


def test_audit_report_sorted_findings() -> None:
    report = AuditReport(
        repo_path="/tmp",
        findings=[
            Finding(
                title="Low",
                description="d",
                severity=Severity.LOW,
                category=FindingCategory.CODE_QUALITY,
                file_path="a.py",
                line_number=1,
                code_snippet="",
                source_scanner="s",
            ),
            Finding(
                title="Critical",
                description="d",
                severity=Severity.CRITICAL,
                category=FindingCategory.SECRET_EXPOSURE,
                file_path="b.py",
                line_number=2,
                code_snippet="",
                source_scanner="s",
            ),
        ],
    )
    sorted_titles = [f.title for f in report.sorted_findings()]
    assert sorted_titles[0] == "Critical"
