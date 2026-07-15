"""Regex-based secret and credential exposure scanner."""

from __future__ import annotations

import re
from pathlib import Path

from security_auditor.models.enums import FindingCategory, Severity
from security_auditor.models.finding import Finding
from security_auditor.scanners.base import BaseScanner
from security_auditor.scanners.utils import (
    extract_snippet,
    find_pattern_matches,
    read_lines,
    relative_path,
)

SECRET_PATTERNS: list[tuple[str, re.Pattern[str], Severity, str]] = [
    (
        "AWS Access Key",
        re.compile(r"AKIA[0-9A-Z]{16}"),
        Severity.CRITICAL,
        "CWE-798",
    ),
    (
        "Generic API Key Assignment",
        re.compile(
            r"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token)\s*=\s*['\"][^'\"]{8,}['\"]"
        ),
        Severity.CRITICAL,
        "CWE-798",
    ),
    (
        "Hardcoded Password",
        re.compile(r"(?i)(password|passwd|pwd)\s*=\s*['\"][^'\"]+['\"]"),
        Severity.HIGH,
        "CWE-259",
    ),
    (
        "Private Key Block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        Severity.CRITICAL,
        "CWE-321",
    ),
    (
        "GitHub Token",
        re.compile(r"ghp_[A-Za-z0-9]{20,}"),
        Severity.CRITICAL,
        "CWE-798",
    ),
    (
        "OpenAI API Key",
        re.compile(r"sk-[A-Za-z0-9]{20,}"),
        Severity.CRITICAL,
        "CWE-798",
    ),
]


class SecretScanner(BaseScanner):
    """Detects hardcoded secrets, tokens, and private keys in source files."""

    def __init__(self) -> None:
        super().__init__(name="secret_scanner")

    def scan(self, repo_path: Path) -> list[Finding]:
        findings: list[Finding] = []

        for title, pattern, severity, cwe_id in SECRET_PATTERNS:
            for file_path, line_no, line_text, match_text in find_pattern_matches(
                repo_path, pattern
            ):
                if self._is_placeholder(match_text):
                    continue

                lines = read_lines(file_path)
                findings.append(
                    Finding(
                        title=f"Exposed Secret: {title}",
                        description=(
                            f"Potential secret detected ({match_text[:12]}...). "
                            "Hardcoded credentials can be extracted from source control."
                        ),
                        severity=severity,
                        category=FindingCategory.SECRET_EXPOSURE,
                        file_path=relative_path(repo_path, file_path),
                        line_number=line_no,
                        code_snippet=extract_snippet(lines, line_no),
                        source_scanner=self.name,
                        cwe_id=cwe_id,
                        confidence=0.92,
                    )
                )

        return findings

    @staticmethod
    def _is_placeholder(value: str) -> bool:
        lowered = value.lower()
        placeholders = {
            "your_api_key",
            "changeme",
            "example",
            "placeholder",
            "xxx",
            "todo",
            "fixme",
            "redacted",
            "dummy",
        }
        return any(token in lowered for token in placeholders)
