"""Extended audit metrics and aggregate report models."""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, Field, computed_field

from security_auditor.models.enums import FindingCategory, Severity, SupportedLanguage
from security_auditor.models.finding import Finding


class SeveritySummary(BaseModel):
    """Count of findings grouped by severity."""

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0

    @classmethod
    def from_findings(cls, findings: list[Finding]) -> SeveritySummary:
        counts = {s: 0 for s in Severity}
        for finding in findings:
            counts[finding.severity] += 1
        return cls(
            critical=counts[Severity.CRITICAL],
            high=counts[Severity.HIGH],
            medium=counts[Severity.MEDIUM],
            low=counts[Severity.LOW],
            info=counts[Severity.INFO],
        )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def total(self) -> int:
        return self.critical + self.high + self.medium + self.low + self.info


class CategorySummary(BaseModel):
    """Findings grouped by security vs. quality dimensions."""

    security: int = 0
    code_quality: int = 0
    code_smell: int = 0
    design_anti_pattern: int = 0
    error_handling: int = 0
    dependency: int = 0

    @classmethod
    def from_findings(cls, findings: list[Finding]) -> CategorySummary:
        summary = cls()
        for finding in findings:
            cat = finding.category
            if cat == FindingCategory.DEPENDENCY:
                summary.dependency += 1
            elif cat == FindingCategory.CODE_SMELL:
                summary.code_smell += 1
            elif cat == FindingCategory.DESIGN_ANTI_PATTERN:
                summary.design_anti_pattern += 1
            elif cat == FindingCategory.ERROR_HANDLING:
                summary.error_handling += 1
            elif cat == FindingCategory.CODE_QUALITY:
                summary.code_quality += 1
            elif cat.is_security:
                summary.security += 1
            else:
                summary.code_quality += 1
        return summary

    @computed_field  # type: ignore[prop-decorator]
    @property
    def total(self) -> int:
        return (
            self.security
            + self.code_quality
            + self.code_smell
            + self.design_anti_pattern
            + self.error_handling
            + self.dependency
        )


class LanguageSummary(BaseModel):
    """Per-language file and finding counts."""

    python_files: int = 0
    java_files: int = 0
    python_findings: int = 0
    java_findings: int = 0
    languages_detected: list[str] = Field(default_factory=list)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def total_files(self) -> int:
        return self.python_files + self.java_files


class AuditMetrics(BaseModel):
    """Extended quality and security measurement dimensions."""

    risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    quality_score: float = Field(default=100.0, ge=0.0, le=100.0)
    security_findings: int = 0
    quality_findings: int = 0
    catalog_patterns_matched: int = 0
    category_summary: CategorySummary = Field(default_factory=CategorySummary)
    language_summary: LanguageSummary = Field(default_factory=LanguageSummary)


class AuditReport(BaseModel):
    """Complete output of a security audit."""

    repo_path: str
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    findings: list[Finding] = Field(default_factory=list)
    severity_summary: SeveritySummary = Field(default_factory=SeveritySummary)
    metrics: AuditMetrics = Field(default_factory=AuditMetrics)
    files_scanned: int = 0
    scanners_used: list[str] = Field(default_factory=list)
    agents_pipeline: list[str] = Field(default_factory=list)
    duration_seconds: float = 0.0
    metadata: dict[str, str] = Field(default_factory=dict)

    def model_post_init(self, __context: object) -> None:
        if not self.severity_summary.total and self.findings:
            self.severity_summary = SeveritySummary.from_findings(self.findings)

    @property
    def risk_score(self) -> float:
        return self.metrics.risk_score

    @property
    def top_findings(self, limit: int = 5) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (f.severity.score, f.confidence),
            reverse=True,
        )[:limit]

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (f.severity.score, f.confidence),
            reverse=True,
        )

    def findings_for_language(self, language: SupportedLanguage) -> list[Finding]:
        return [f for f in self.findings if f.language == language]
