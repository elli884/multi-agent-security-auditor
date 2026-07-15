"""Analyzer agent. Enriches, deduplicates, and prioritizes findings."""

from __future__ import annotations

from dataclasses import dataclass

from security_auditor.agents.base import BaseAgent
from security_auditor.agents.scanner_agent import ScanResult
from security_auditor.models.enums import AgentRole, Severity
from security_auditor.models.finding import Finding

EXPLANATION_TEMPLATES: dict[str, str] = {
    "secret_exposure": (
        "Secrets in source code are exposed to anyone with repository access and often "
        "leak via CI logs or forks. Rotate the credential immediately and move it to a "
        "secret manager or environment variable."
    ),
    "injection": (
        "Injection flaws occur when untrusted input is executed as code or SQL. Attackers "
        "can exfiltrate data or take over systems. Use parameterized queries and avoid "
        "dynamic evaluation."
    ),
    "insecure_deserialization": (
        "Deserializing untrusted data can trigger arbitrary code execution. Prefer safe "
        "formats like JSON and validate schemas before processing."
    ),
    "command_injection": (
        "Passing user input to shell commands enables remote code execution. Use argument "
        "lists with shell=False and strict input validation."
    ),
    "dependency": (
        "Vulnerable dependencies are a leading cause of breaches. Upgrade to patched "
        "versions and automate dependency scanning in CI."
    ),
    "cryptography": (
        "Weak or misconfigured cryptography undermines confidentiality and integrity. "
        "Use modern algorithms, enable certificate verification, and follow OWASP guidance."
    ),
    "configuration": (
        "Insecure defaults such as debug mode expose internals and expand the attack "
        "surface. Harden configuration for production deployments."
    ),
    "broken_auth": (
        "Authentication weaknesses allow unauthorized access. Enforce strong secrets, "
        "multi-factor authentication, and secure session handling."
    ),
    "sensitive_data": (
        "Sensitive data must be encrypted in transit and at rest with strict access "
        "controls and minimal retention."
    ),
    "code_quality": (
        "While not always immediately exploitable, code quality issues often become "
        "security vulnerabilities as the codebase evolves."
    ),
    "code_smell": (
        "Code smells are frequently observed in top OSS repositories and correlate with "
        "higher maintenance cost and defect rates over time."
    ),
    "design_anti_pattern": (
        "Design anti-patterns (god classes, broken singletons, poor encapsulation) reduce "
        "maintainability and are among the most common issues in large open-source codebases."
    ),
    "error_handling": (
        "Poor error handling (empty catch, broad catch, swallowed exceptions) hides failures "
        "and is a top-10 maintainability issue in SonarQube-calibrated OSS samples."
    ),
}


@dataclass
class AnalysisResult:
    """Enriched findings after analyzer processing."""

    scan_result: ScanResult
    findings: list[Finding]
    deduplicated_count: int = 0


class AnalyzerAgent(BaseAgent[ScanResult, AnalysisResult]):
    """Adds contextual explanations and computes risk prioritization."""

    def __init__(self) -> None:
        super().__init__(role=AgentRole.ANALYZER)

    def run(self, payload: ScanResult) -> AnalysisResult:
        deduplicated = self._deduplicate(payload.findings)
        enriched = [self._enrich(finding) for finding in deduplicated]
        prioritized = sorted(
            enriched,
            key=lambda f: (f.severity.score, f.confidence),
            reverse=True,
        )

        return AnalysisResult(
            scan_result=payload,
            findings=prioritized,
            deduplicated_count=len(payload.findings) - len(prioritized),
        )

    def _deduplicate(self, findings: list[Finding]) -> list[Finding]:
        seen: set[str] = set()
        unique: list[Finding] = []
        for finding in findings:
            if finding.fingerprint in seen:
                continue
            seen.add(finding.fingerprint)
            unique.append(finding)
        return unique

    def _enrich(self, finding: Finding) -> Finding:
        template = EXPLANATION_TEMPLATES.get(
            finding.category.value,
            "Review this finding and assess exploitability in your deployment context.",
        )
        explanation = (
            f"{template} Detected by `{finding.source_scanner}` "
            f"at {finding.file_path}:{finding.line_number}."
        )
        if finding.pattern_id:
            explanation += f" Catalog rule `{finding.pattern_id}` (OSS prevalence: {finding.oss_prevalence or 'n/a'})."
        boosted_confidence = min(finding.confidence + self._severity_boost(finding), 1.0)
        return finding.model_copy(
            update={
                "explanation": explanation,
                "confidence": boosted_confidence,
            }
        )

    @staticmethod
    def _severity_boost(finding: Finding) -> float:
        boosts = {
            Severity.CRITICAL: 0.05,
            Severity.HIGH: 0.03,
            Severity.MEDIUM: 0.01,
            Severity.LOW: 0.0,
            Severity.INFO: 0.0,
        }
        return boosts[finding.severity]

    def compute_risk_score(self, findings: list[Finding]) -> float:
        """Map findings to a 0-100 risk score for dashboards."""
        if not findings:
            return 0.0
        weights = {
            Severity.CRITICAL: 25,
            Severity.HIGH: 15,
            Severity.MEDIUM: 8,
            Severity.LOW: 3,
            Severity.INFO: 1,
        }
        raw = sum(weights[f.severity] * f.confidence for f in findings)
        return min(round(raw, 1), 100.0)
