"""Build audit metrics from scan findings."""

from __future__ import annotations

from pathlib import Path

from security_auditor.models.enums import FindingCategory, SupportedLanguage
from security_auditor.models.finding import Finding
from security_auditor.models.report import AuditMetrics, CategorySummary, LanguageSummary
from security_auditor.scanners.utils import count_files_by_language


class MetricsBuilder:
    """Computes extended quality and security metrics for audit reports."""

    QUALITY_CATEGORIES = {
        FindingCategory.CODE_QUALITY,
        FindingCategory.CODE_SMELL,
        FindingCategory.DESIGN_ANTI_PATTERN,
        FindingCategory.ERROR_HANDLING,
    }

    def build(
        self,
        findings: list[Finding],
        repo_path: str,
        risk_score: float,
    ) -> AuditMetrics:
        file_counts = count_files_by_language(Path(repo_path))
        lang_summary = LanguageSummary(
            python_files=file_counts["python"],
            java_files=file_counts["java"],
            python_findings=sum(
                1 for f in findings if f.language == SupportedLanguage.PYTHON
            ),
            java_findings=sum(
                1 for f in findings if f.language == SupportedLanguage.JAVA
            ),
            languages_detected=self._detected_languages(file_counts),
        )

        category_summary = CategorySummary.from_findings(findings)
        quality_findings = [f for f in findings if f.category in self.QUALITY_CATEGORIES]
        security_findings = [f for f in findings if f.category.is_security or f.category == FindingCategory.DEPENDENCY]

        return AuditMetrics(
            risk_score=risk_score,
            quality_score=self.compute_quality_score(quality_findings),
            security_findings=len(security_findings),
            quality_findings=len(quality_findings),
            catalog_patterns_matched=sum(1 for f in findings if f.pattern_id),
            category_summary=category_summary,
            language_summary=lang_summary,
        )

    def compute_quality_score(self, findings: list[Finding]) -> float:
        """Higher is better. Starts at 100 and subtracts weighted quality penalties."""
        if not findings:
            return 100.0
        weights = {
            FindingCategory.DESIGN_ANTI_PATTERN: 6,
            FindingCategory.ERROR_HANDLING: 4,
            FindingCategory.CODE_SMELL: 2,
            FindingCategory.CODE_QUALITY: 3,
        }
        penalty = sum(
            weights.get(f.category, 2) * f.confidence for f in findings
        )
        return max(round(100.0 - min(penalty, 95.0), 1), 5.0)

    @staticmethod
    def _detected_languages(file_counts: dict[str, int]) -> list[str]:
        langs: list[str] = []
        if file_counts.get("python", 0) > 0:
            langs.append("python")
        if file_counts.get("java", 0) > 0:
            langs.append("java")
        return langs
