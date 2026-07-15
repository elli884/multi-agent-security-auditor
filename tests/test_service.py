"""Tests for audit service and reporters."""

import json
from pathlib import Path

from security_auditor.reporters.json_reporter import JSONReporter
from security_auditor.reporters.markdown_reporter import MarkdownReporter
from security_auditor.services.audit_service import AuditService


def test_audit_service_runs_on_sandbox(sandbox_path: Path, audit_service: AuditService) -> None:
    report = audit_service.audit(sandbox_path)
    assert report.severity_summary.total > 0
    assert report.repo_path.endswith("vulnerable_app")


def test_audit_service_export_markdown(
    sandbox_path: Path,
    audit_service: AuditService,
    tmp_path: Path,
) -> None:
    output = tmp_path / "report.md"
    report = audit_service.audit_and_export(sandbox_path, output, fmt="markdown")
    assert output.exists()
    content = output.read_text(encoding="utf-8")
    assert "# Security Audit Report" in content
    assert report.severity_summary.total > 0


def test_audit_service_export_json(
    sandbox_path: Path,
    audit_service: AuditService,
    tmp_path: Path,
) -> None:
    output = tmp_path / "report.json"
    audit_service.audit_and_export(sandbox_path, output, fmt="json")
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert "findings" in payload
    assert len(payload["findings"]) > 0


def test_json_reporter_roundtrip(sandbox_path: Path, audit_service: AuditService) -> None:
    report = audit_service.audit(sandbox_path)
    rendered = JSONReporter().render(report)
    data = json.loads(rendered)
    assert data["metrics"]["risk_score"] == report.metrics.risk_score


def test_markdown_reporter_includes_fixes(sandbox_path: Path, audit_service: AuditService) -> None:
    report = audit_service.audit(sandbox_path)
    rendered = MarkdownReporter().render(report)
    assert "**Fix:**" in rendered
    assert "Agent Pipeline" in rendered
