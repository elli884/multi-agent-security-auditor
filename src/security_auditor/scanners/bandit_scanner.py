"""Bandit-based Python security scanner."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from security_auditor.models.enums import FindingCategory, Severity
from security_auditor.models.finding import Finding
from security_auditor.scanners.base import BaseScanner
from security_auditor.scanners.utils import extract_snippet, iter_source_files, read_lines, relative_path

SEVERITY_MAP = {
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}

CWE_CATEGORY_MAP = {
    "78": FindingCategory.COMMAND_INJECTION,
    "89": FindingCategory.INJECTION,
    "94": FindingCategory.INJECTION,
    "259": FindingCategory.BROKEN_AUTH,
    "295": FindingCategory.CRYPTOGRAPHY,
    "327": FindingCategory.CRYPTOGRAPHY,
    "502": FindingCategory.INSECURE_DESERIALIZATION,
    "601": FindingCategory.INJECTION,
    "605": FindingCategory.INJECTION,
}


class BanditScanner(BaseScanner):
    """Wraps the Bandit CLI to detect common Python security issues."""

    def __init__(self) -> None:
        super().__init__(name="bandit")

    def scan(self, repo_path: Path) -> list[Finding]:
        python_files = iter_source_files(repo_path, {".py", ".pyw"})
        if not python_files:
            return []

        cmd = [
            sys.executable,
            "-m",
            "bandit",
            "-r",
            str(repo_path),
            "-f",
            "json",
            "-q",
            "--exclude",
            ".venv,venv,node_modules",
        ]

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return []

        if not result.stdout.strip():
            return []

        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError:
            return []

        findings: list[Finding] = []
        for item in payload.get("results", []):
            file_path = Path(item.get("filename", ""))
            line_number = int(item.get("line_number", 1))
            lines = read_lines(file_path)
            cwe_id = self._extract_cwe(item.get("issue_cwe", {}))
            category = CWE_CATEGORY_MAP.get(
                cwe_id.replace("CWE-", "") if cwe_id else "",
                FindingCategory.CODE_QUALITY,
            )

            findings.append(
                Finding(
                    title=item.get("test_id", "B000") + ": " + item.get("issue_text", "Security issue"),
                    description=item.get("issue_text", "Bandit detected a security issue."),
                    severity=SEVERITY_MAP.get(item.get("issue_severity", "LOW"), Severity.LOW),
                    category=category,
                    file_path=relative_path(repo_path, file_path),
                    line_number=line_number,
                    code_snippet=extract_snippet(lines, line_number),
                    source_scanner=self.name,
                    cwe_id=cwe_id,
                    confidence=float(item.get("issue_confidence", "MEDIUM") == "HIGH") * 0.3 + 0.7,
                )
            )

        return findings

    @staticmethod
    def _extract_cwe(cwe_payload: object) -> str | None:
        if isinstance(cwe_payload, dict):
            cwe_id = cwe_payload.get("id")
            if cwe_id:
                return f"CWE-{cwe_id}"
        return None
