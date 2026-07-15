"""Example script demonstrating programmatic audit usage."""

from pathlib import Path

from security_auditor.services.audit_service import AuditService


def main() -> None:
    sandbox = Path(__file__).resolve().parents[1] / "sandbox" / "vulnerable_app"
    output = Path(__file__).resolve().parents[1] / "reports" / "example_audit.md"

    service = AuditService()
    report = service.audit_and_export(sandbox, output, fmt="markdown")

    print(f"Audit complete: {report.severity_summary.total} findings")
    print(f"Risk score: {report.risk_score}/100")
    print(f"Report: {output.resolve()}")

    for finding in report.top_findings:
        print(f"  [{finding.severity.value}] {finding.title}")


if __name__ == "__main__":
    main()
