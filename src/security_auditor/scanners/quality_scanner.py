"""OSS-calibrated quality and design-pattern scanner for Python and Java."""

from __future__ import annotations

from pathlib import Path

from security_auditor.catalog.pattern_catalog import PatternCatalog, PatternDefinition
from security_auditor.models.enums import (
    FindingCategory,
    Severity,
    SupportedLanguage,
)
from security_auditor.models.finding import Finding
from security_auditor.scanners.base import BaseScanner
from security_auditor.scanners.utils import (
    JAVA_EXTENSIONS,
    PYTHON_EXTENSIONS,
    detect_language,
    extract_snippet,
    find_pattern_matches,
    iter_source_files,
    read_lines,
    relative_path,
)

EXTENSIONS_BY_LANGUAGE = {
    SupportedLanguage.PYTHON: PYTHON_EXTENSIONS,
    SupportedLanguage.JAVA: JAVA_EXTENSIONS,
}

GOD_CLASS_LINE_THRESHOLD = 400
GOD_CLASS_METHOD_THRESHOLD = 25


class QualityScanner(BaseScanner):
    """Applies OSS-calibrated patterns plus structural heuristics."""

    def __init__(self, catalog: PatternCatalog | None = None) -> None:
        super().__init__(name="quality_scanner")
        self._catalog = catalog or PatternCatalog()

    def scan(self, repo_path: Path) -> list[Finding]:
        findings: list[Finding] = []

        for pattern in self._catalog.patterns:
            extensions = EXTENSIONS_BY_LANGUAGE.get(pattern.language)
            if not extensions:
                continue

            if pattern.multiline:
                findings.extend(self._scan_catalog_multiline(repo_path, pattern, extensions))
            else:
                findings.extend(self._scan_catalog_line(repo_path, pattern, extensions))

        findings.extend(self._scan_god_classes(repo_path))
        findings.extend(self._scan_deep_nesting(repo_path))

        return findings

    def _scan_catalog_line(
        self,
        repo_path: Path,
        pattern: PatternDefinition,
        extensions: set[str],
    ) -> list[Finding]:
        findings: list[Finding] = []
        for file_path, line_no, _line, _match in find_pattern_matches(
            repo_path, pattern.regex, extensions
        ):
            if self._should_skip(file_path, line_no, pattern):
                continue
            lines = read_lines(file_path)
            findings.append(self._from_pattern(repo_path, file_path, line_no, lines, pattern))
        return findings

    def _scan_catalog_multiline(
        self,
        repo_path: Path,
        pattern: PatternDefinition,
        extensions: set[str],
    ) -> list[Finding]:
        findings: list[Finding] = []
        for file_path in iter_source_files(repo_path, extensions):
            content = "\n".join(read_lines(file_path))
            for match in pattern.regex.finditer(content):
                line_number = content[: match.start()].count("\n") + 1
                if self._should_skip(file_path, line_number, pattern):
                    continue
                lines = read_lines(file_path)
                findings.append(
                    self._from_pattern(repo_path, file_path, line_number, lines, pattern)
                )
        return findings

    def _from_pattern(
        self,
        repo_path: Path,
        file_path: Path,
        line_no: int,
        lines: list[str],
        pattern: PatternDefinition,
    ) -> Finding:
        confidence = {"high": 0.92, "medium": 0.82, "low": 0.72}.get(pattern.prevalence, 0.8)
        return Finding(
            title=pattern.title,
            description=pattern.description,
            severity=pattern.severity,
            category=pattern.category,
            file_path=relative_path(repo_path, file_path),
            line_number=line_no,
            code_snippet=extract_snippet(lines, line_no),
            source_scanner=self.name,
            cwe_id=pattern.cwe_id,
            confidence=confidence,
            language=pattern.language,
            pattern_id=pattern.id,
            oss_prevalence=pattern.prevalence,
        )

    def _scan_god_classes(self, repo_path: Path) -> list[Finding]:
        findings: list[Finding] = []
        for extensions, language in (
            (PYTHON_EXTENSIONS, SupportedLanguage.PYTHON),
            (JAVA_EXTENSIONS, SupportedLanguage.JAVA),
        ):
            method_pattern = (
                r"^\s*def\s+\w+"
                if language == SupportedLanguage.PYTHON
                else r"^\s*(?:public|private|protected)?\s*(?:static\s+)?[\w<>\[\]]+\s+\w+\s*\("
            )
            import re

            method_re = re.compile(method_pattern)

            for file_path in iter_source_files(repo_path, extensions):
                lines = read_lines(file_path)
                if len(lines) < GOD_CLASS_LINE_THRESHOLD:
                    continue
                method_count = sum(1 for line in lines if method_re.search(line))
                if method_count < GOD_CLASS_METHOD_THRESHOLD:
                    continue

                findings.append(
                    Finding(
                        title="God Class / Oversized Module",
                        description=(
                            f"File has {len(lines)} lines and ~{method_count} methods. "
                            "Large classes are a common maintainability anti-pattern in top OSS "
                            "repos and correlate with higher defect rates."
                        ),
                        severity=Severity.MEDIUM,
                        category=FindingCategory.DESIGN_ANTI_PATTERN,
                        file_path=relative_path(repo_path, file_path),
                        line_number=1,
                        code_snippet=extract_snippet(lines, 1),
                        source_scanner=self.name,
                        confidence=0.78,
                        language=language,
                        pattern_id="STRUCT001",
                        oss_prevalence="high",
                    )
                )
        return findings

    def _scan_deep_nesting(self, repo_path: Path) -> list[Finding]:
        findings: list[Finding] = []
        for file_path in iter_source_files(repo_path, PYTHON_EXTENSIONS | JAVA_EXTENSIONS):
            lines = read_lines(file_path)
            for line_no, line in enumerate(lines, start=1):
                stripped = line.lstrip()
                indent = len(line) - len(stripped)
                if indent >= 24 and stripped:
                    findings.append(
                        Finding(
                            title="Deep Nesting (>6 levels)",
                            description=(
                                "Deeply nested logic is a frequent readability issue in "
                                "large OSS codebases. Extract methods or use guard clauses."
                            ),
                            severity=Severity.LOW,
                            category=FindingCategory.CODE_SMELL,
                            file_path=relative_path(repo_path, file_path),
                            line_number=line_no,
                            code_snippet=extract_snippet(lines, line_no),
                            source_scanner=self.name,
                            confidence=0.7,
                            language=detect_language(file_path),
                            pattern_id="STRUCT002",
                            oss_prevalence="high",
                        )
                    )
                    break
        return findings

    @staticmethod
    def _should_skip(file_path: Path, line_no: int, pattern: PatternDefinition) -> bool:
        lines = read_lines(file_path)
        if line_no > len(lines):
            return True
        line = lines[line_no - 1]
        if pattern.id in {"PY014", "JAVA014"} and "test" in file_path.name.lower():
            return "assert" in line or "@Test" in line
        if pattern.id == "PY003" and "# nosec" in line:
            return True
        return False
