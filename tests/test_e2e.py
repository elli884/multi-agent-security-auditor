"""End-to-end self-audit: the tool audits its own sandbox recursively."""

from pathlib import Path

from security_auditor.services.audit_service import AuditService


def test_self_audit_recursive() -> None:
    """Verify the auditor finds known vulnerability classes in the sandbox."""
    sandbox = Path(__file__).resolve().parents[1] / "sandbox" / "vulnerable_app"
    service = AuditService()
    report = service.audit(sandbox)

    categories = {f.category.value for f in report.findings}
    severities = {f.severity.value for f in report.findings}

    assert "secret_exposure" in categories
    assert "injection" in categories or "command_injection" in categories
    assert "dependency" in categories
    assert "critical" in severities or "high" in severities
    assert report.severity_summary.total >= 15
    assert report.metrics.catalog_patterns_matched >= 5
    assert report.metrics.language_summary.java_findings > 0
    assert all(f.explanation for f in report.findings)
    assert all(f.fix_suggestion for f in report.findings)
