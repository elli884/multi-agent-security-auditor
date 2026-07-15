"""OWASP-oriented pattern scanner for dangerous code constructs."""

from __future__ import annotations

import re
from pathlib import Path

from security_auditor.models.enums import FindingCategory, Severity, SupportedLanguage
from security_auditor.models.finding import Finding
from security_auditor.scanners.base import BaseScanner
from security_auditor.scanners.utils import (
    detect_language,
    extract_snippet,
    find_pattern_matches,
    iter_source_files,
    read_lines,
    relative_path,
)

OWASP_PATTERNS: list[tuple[str, re.Pattern[str], Severity, FindingCategory, str, str]] = [
    (
        "Use of eval()",
        re.compile(r"\beval\s*\("),
        Severity.HIGH,
        FindingCategory.INJECTION,
        "CWE-94",
        "eval executes arbitrary Python code and enables code injection.",
    ),
    (
        "Use of exec()",
        re.compile(r"\bexec\s*\("),
        Severity.HIGH,
        FindingCategory.INJECTION,
        "CWE-94",
        "exec executes dynamic code and should be avoided in production paths.",
    ),
    (
        "Pickle Deserialization",
        re.compile(r"\bpickle\.loads?\s*\("),
        Severity.HIGH,
        FindingCategory.INSECURE_DESERIALIZATION,
        "CWE-502",
        "pickle can execute arbitrary code during deserialization.",
    ),
    (
        "Subprocess shell=True",
        re.compile(
            r"subprocess\.(?:run|Popen|call|check_output)\([\s\S]*?shell\s*=\s*True",
            re.MULTILINE,
        ),
        Severity.HIGH,
        FindingCategory.COMMAND_INJECTION,
        "CWE-78",
        "shell=True enables command injection when user input reaches the command.",
    ),
    (
        "SQL String Concatenation",
        re.compile(r"(?i)(execute|cursor\.execute)\s*\(\s*[f\"'].*(SELECT|INSERT|UPDATE|DELETE)"),
        Severity.HIGH,
        FindingCategory.INJECTION,
        "CWE-89",
        "Dynamic SQL built via string concatenation is vulnerable to SQL injection.",
    ),
    (
        "MD5 Hash Usage",
        re.compile(r"\bhashlib\.md5\s*\("),
        Severity.MEDIUM,
        FindingCategory.CRYPTOGRAPHY,
        "CWE-327",
        "MD5 is cryptographically broken and unsuitable for security-sensitive hashing.",
    ),
    (
        "Insecure verify=False",
        re.compile(r"verify\s*=\s*False"),
        Severity.MEDIUM,
        FindingCategory.CRYPTOGRAPHY,
        "CWE-295",
        "Disabling TLS certificate verification enables machine-in-the-middle attacks.",
    ),
    (
        "Debug Mode Enabled",
        re.compile(r"(?i)(DEBUG|FLASK_ENV|DJANGO_DEBUG)\s*=\s*True"),
        Severity.MEDIUM,
        FindingCategory.CONFIGURATION,
        "CWE-489",
        "Debug mode can leak stack traces and sensitive internals in production.",
    ),
]


class PatternScanner(BaseScanner):
    """Detects dangerous patterns aligned with OWASP Top 10 categories."""

    def __init__(self) -> None:
        super().__init__(name="pattern_scanner")

    def scan(self, repo_path: Path) -> list[Finding]:
        findings: list[Finding] = []

        for title, pattern, severity, category, cwe_id, description in OWASP_PATTERNS:
            if pattern.flags & re.MULTILINE and "[\\s\\S]" in pattern.pattern:
                findings.extend(
                    self._scan_multiline(
                        repo_path, title, pattern, severity, category, cwe_id, description
                    )
                )
                continue

            for file_path, line_no, _line_text, _match in find_pattern_matches(
                repo_path, pattern, {".py", ".pyw"}
            ):
                lines = read_lines(file_path)
                findings.append(
                    Finding(
                        title=title,
                        description=description,
                        severity=severity,
                        category=category,
                        file_path=relative_path(repo_path, file_path),
                        line_number=line_no,
                        code_snippet=extract_snippet(lines, line_no),
                        source_scanner=self.name,
                        cwe_id=cwe_id,
                        confidence=0.85,
                        language=SupportedLanguage.PYTHON,
                    )
                )

        return findings

    def _scan_multiline(
        self,
        repo_path: Path,
        title: str,
        pattern: re.Pattern[str],
        severity: Severity,
        category: FindingCategory,
        cwe_id: str,
        description: str,
    ) -> list[Finding]:
        findings: list[Finding] = []
        for file_path in iter_source_files(repo_path, {".py", ".pyw"}):
            content = "\n".join(read_lines(file_path))
            for match in pattern.finditer(content):
                line_number = content[: match.start()].count("\n") + 1
                lines = read_lines(file_path)
                findings.append(
                    Finding(
                        title=title,
                        description=description,
                        severity=severity,
                        category=category,
                        file_path=relative_path(repo_path, file_path),
                        line_number=line_number,
                        code_snippet=extract_snippet(lines, line_number),
                        source_scanner=self.name,
                        cwe_id=cwe_id,
                        confidence=0.85,
                        language=SupportedLanguage.PYTHON,
                    )
                )
        return findings
