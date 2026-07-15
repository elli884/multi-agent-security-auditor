"""Java security and OWASP pattern scanner."""

from __future__ import annotations

import re
from pathlib import Path

from security_auditor.models.enums import FindingCategory, Severity, SupportedLanguage
from security_auditor.models.finding import Finding
from security_auditor.scanners.base import BaseScanner
from security_auditor.scanners.utils import (
    JAVA_EXTENSIONS,
    detect_language,
    extract_snippet,
    find_pattern_matches,
    iter_source_files,
    read_lines,
    relative_path,
)

JAVA_SECURITY_PATTERNS: list[
    tuple[str, re.Pattern[str], Severity, FindingCategory, str, str, bool]
] = [
    (
        "Runtime.exec() Command Execution",
        re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\("),
        Severity.HIGH,
        FindingCategory.COMMAND_INJECTION,
        "CWE-78",
        "Runtime.exec with untrusted input enables OS command injection.",
        False,
    ),
    (
        "ProcessBuilder Shell Invocation",
        re.compile(r"new\s+ProcessBuilder\s*\([^)]*[\"'].*(sh|bash|cmd)"),
        Severity.HIGH,
        FindingCategory.COMMAND_INJECTION,
        "CWE-78",
        "Spawning shell processes with user-controlled arguments is dangerous.",
        False,
    ),
    (
        "Java Object Deserialization",
        re.compile(r"ObjectInputStream\s*\([^)]*\)[\s\S]*?\.readObject\s*\(", re.DOTALL),
        Severity.HIGH,
        FindingCategory.INSECURE_DESERIALIZATION,
        "CWE-502",
        "Java deserialization of untrusted data can lead to remote code execution.",
        True,
    ),
    (
        "SQL Statement Concatenation",
        re.compile(
            r"(executeQuery|executeUpdate|execute)\s*\(\s*[\"'].*\+|"
            r"String\.format\s*\(\s*[\"'].*(SELECT|INSERT|UPDATE|DELETE)"
        ),
        Severity.HIGH,
        FindingCategory.INJECTION,
        "CWE-89",
        "Building SQL via string concatenation is vulnerable to SQL injection.",
        False,
    ),
    (
        "Trust All Certificates",
        re.compile(r"TrustAll|ALLOW_ALL_HOSTNAME_VERIFIER|InsecureTrustManager"),
        Severity.MEDIUM,
        FindingCategory.CRYPTOGRAPHY,
        "CWE-295",
        "Disabling TLS hostname or certificate verification enables MITM attacks.",
        False,
    ),
    (
        "Weak Random for Security",
        re.compile(r"new\s+java\.util\.Random\s*\("),
        Severity.MEDIUM,
        FindingCategory.CRYPTOGRAPHY,
        "CWE-330",
        "java.util.Random is not cryptographically secure; use SecureRandom.",
        False,
    ),
    (
        "MD5 MessageDigest",
        re.compile(r"MessageDigest\.getInstance\s*\(\s*[\"']MD5[\"']\s*\)"),
        Severity.MEDIUM,
        FindingCategory.CRYPTOGRAPHY,
        "CWE-327",
        "MD5 is unsuitable for password hashing or integrity protection.",
        False,
    ),
    (
        "Hardcoded JDBC Credentials",
        re.compile(
            r"jdbc:(?:mysql|postgresql|oracle):\/\/[^:]+:[^@]+@|"
            r"DriverManager\.getConnection\s*\(\s*[\"']jdbc:[^\"']+[\"']\s*,\s*[\"'][^\"']+[\"']"
        ),
        Severity.CRITICAL,
        FindingCategory.SECRET_EXPOSURE,
        "CWE-798",
        "Database credentials embedded in source code are easily leaked.",
        False,
    ),
]


class JavaPatternScanner(BaseScanner):
    """Detects Java-specific security anti-patterns."""

    def __init__(self) -> None:
        super().__init__(name="java_pattern_scanner")

    def supports(self, repo_path: Path) -> bool:
        return any(
            p.suffix.lower() in JAVA_EXTENSIONS
            for p in iter_source_files(repo_path, JAVA_EXTENSIONS)
        )

    def scan(self, repo_path: Path) -> list[Finding]:
        findings: list[Finding] = []

        for title, pattern, severity, category, cwe_id, description, multiline in (
            JAVA_SECURITY_PATTERNS
        ):
            if multiline:
                findings.extend(
                    self._scan_multiline(
                        repo_path, title, pattern, severity, category, cwe_id, description
                    )
                )
            else:
                for file_path, line_no, _line, _match in find_pattern_matches(
                    repo_path, pattern, JAVA_EXTENSIONS
                ):
                    lines = read_lines(file_path)
                    findings.append(
                        self._build_finding(
                            repo_path,
                            file_path,
                            line_no,
                            lines,
                            title,
                            description,
                            severity,
                            category,
                            cwe_id,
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
        for file_path in iter_source_files(repo_path, JAVA_EXTENSIONS):
            content = "\n".join(read_lines(file_path))
            for match in pattern.finditer(content):
                line_number = content[: match.start()].count("\n") + 1
                lines = read_lines(file_path)
                findings.append(
                    self._build_finding(
                        repo_path,
                        file_path,
                        line_number,
                        lines,
                        title,
                        description,
                        severity,
                        category,
                        cwe_id,
                    )
                )
        return findings

    def _build_finding(
        self,
        repo_path: Path,
        file_path: Path,
        line_no: int,
        lines: list[str],
        title: str,
        description: str,
        severity: Severity,
        category: FindingCategory,
        cwe_id: str,
    ) -> Finding:
        return Finding(
            title=title,
            description=description,
            severity=severity,
            category=category,
            file_path=relative_path(repo_path, file_path),
            line_number=line_no,
            code_snippet=extract_snippet(lines, line_no),
            source_scanner=self.name,
            cwe_id=cwe_id,
            confidence=0.88,
            language=detect_language(file_path),
        )
