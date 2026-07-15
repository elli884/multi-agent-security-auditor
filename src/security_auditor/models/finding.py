"""Domain models for individual security findings."""

from __future__ import annotations

import hashlib
from typing import Optional

from pydantic import BaseModel, Field

from security_auditor.models.enums import FindingCategory, Severity, SupportedLanguage


class FixSuggestion(BaseModel):
    """Remediation guidance produced by the Fixer agent."""

    summary: str
    detailed_steps: list[str] = Field(default_factory=list)
    example_code: Optional[str] = None
    references: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    """A single security or quality issue discovered during an audit."""

    title: str
    description: str
    severity: Severity
    category: FindingCategory
    file_path: str
    line_number: int
    code_snippet: str
    source_scanner: str
    cwe_id: Optional[str] = None
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    explanation: Optional[str] = None
    fix_suggestion: Optional[FixSuggestion] = None
    fingerprint: Optional[str] = None
    language: Optional[SupportedLanguage] = None
    pattern_id: Optional[str] = None
    oss_prevalence: Optional[str] = Field(
        default=None,
        description="How common this issue is in top OSS repos: high, medium, low",
    )

    def model_post_init(self, __context: object) -> None:
        if self.fingerprint is None:
            raw = (
                f"{self.file_path}:{self.line_number}:{self.title}:"
                f"{self.category}:{self.pattern_id or ''}"
            )
            self.fingerprint = hashlib.sha256(raw.encode()).hexdigest()[:16]

    def enrich(self, explanation: str) -> Finding:
        """Return a copy with analyzer explanation attached."""
        return self.model_copy(update={"explanation": explanation})

    def with_fix(self, fix: FixSuggestion) -> Finding:
        """Return a copy with fix suggestion attached."""
        return self.model_copy(update={"fix_suggestion": fix})
