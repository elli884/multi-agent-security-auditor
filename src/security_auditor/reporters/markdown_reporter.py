"""Markdown report exporter."""

from __future__ import annotations

from security_auditor.models.report import AuditReport
from security_auditor.reporters.base import BaseReporter


class MarkdownReporter(BaseReporter):
    """Renders human-readable Markdown audit reports."""

    def __init__(self) -> None:
        super().__init__(name="markdown")

    def render(self, report: AuditReport) -> str:
        lines: list[str] = [
            "# Security Audit Report",
            "",
            f"**Repository:** `{report.repo_path}`  ",
            f"**Scanned at:** {report.scanned_at.isoformat()}  ",
            f"**Risk score:** {report.metrics.risk_score}/100  ",
            f"**Quality score:** {report.metrics.quality_score}/100  ",
            f"**Duration:** {report.duration_seconds}s  ",
            f"**Files scanned:** {report.files_scanned}  ",
            f"**Languages:** {', '.join(report.metrics.language_summary.languages_detected) or 'none'}  ",
            "",
            "## Extended Metrics",
            "",
            "| Metric | Value |",
            "|--------|-------|",
            f"| Security findings | {report.metrics.security_findings} |",
            f"| Quality findings | {report.metrics.quality_findings} |",
            f"| Catalog rules matched | {report.metrics.catalog_patterns_matched} |",
            f"| Python files / findings | {report.metrics.language_summary.python_files} / {report.metrics.language_summary.python_findings} |",
            f"| Java files / findings | {report.metrics.language_summary.java_files} / {report.metrics.language_summary.java_findings} |",
            "",
            "## Category Breakdown",
            "",
            "| Category | Count |",
            "|----------|-------|",
            f"| Security | {report.metrics.category_summary.security} |",
            f"| Code smell | {report.metrics.category_summary.code_smell} |",
            f"| Design anti-pattern | {report.metrics.category_summary.design_anti_pattern} |",
            f"| Error handling | {report.metrics.category_summary.error_handling} |",
            f"| Dependency | {report.metrics.category_summary.dependency} |",
            f"| Code quality | {report.metrics.category_summary.code_quality} |",
            "",
            "## Severity Summary",
            "",
            "| Severity | Count |",
            "|----------|-------|",
            f"| Critical | {report.severity_summary.critical} |",
            f"| High | {report.severity_summary.high} |",
            f"| Medium | {report.severity_summary.medium} |",
            f"| Low | {report.severity_summary.low} |",
            f"| Info | {report.severity_summary.info} |",
            "",
            "## Agent Pipeline",
            "",
            " -> ".join(f"`{agent}`" for agent in report.agents_pipeline),
            "",
            "## Findings",
            "",
        ]

        if not report.findings:
            lines.append("_No security findings detected._")
        else:
            for idx, finding in enumerate(report.sorted_findings(), start=1):
                lines.extend(
                    [
                        f"### {idx}. [{finding.severity.value.upper()}] {finding.title}",
                        "",
                        f"- **File:** `{finding.file_path}:{finding.line_number}`",
                        f"- **Category:** {finding.category.value}",
                        f"- **Scanner:** {finding.source_scanner}",
                        f"- **Language:** {finding.language.value if finding.language else 'n/a'}",
                        f"- **Pattern:** {finding.pattern_id or 'n/a'}",
                        f"- **CWE:** {finding.cwe_id or 'N/A'}",
                        f"- **Confidence:** {finding.confidence:.0%}",
                        "",
                        finding.description,
                        "",
                    ]
                )
                if finding.explanation:
                    lines.extend(["**Analysis:**", "", finding.explanation, ""])
                if finding.code_snippet:
                    lines.extend(
                        [
                            "**Code:**",
                            "",
                            "```",
                            finding.code_snippet,
                            "```",
                            "",
                        ]
                    )
                if finding.fix_suggestion:
                    fix = finding.fix_suggestion
                    lines.extend(
                        [
                            f"**Fix:** {fix.summary}",
                            "",
                            "**Steps:**",
                            "",
                        ]
                    )
                    lines.extend(f"1. {step}" for step in fix.detailed_steps)
                    lines.append("")
                    if fix.example_code:
                        lines.extend(
                            [
                                "**Example:**",
                                "",
                                "```python",
                                fix.example_code.strip(),
                                "```",
                                "",
                            ]
                        )

        return "\n".join(lines)
