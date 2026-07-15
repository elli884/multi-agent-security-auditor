"""Dependency vulnerability scanner using a bundled advisory database."""

from __future__ import annotations

import json
import re
from pathlib import Path

from security_auditor.models.enums import FindingCategory, Severity
from security_auditor.models.finding import Finding
from security_auditor.scanners.base import BaseScanner

REQUIREMENT_PATTERN = re.compile(
    r"^([A-Za-z0-9_.\-]+)\s*(?:==|>=|<=|~=|!=|>|<)\s*([0-9][0-9A-Za-z.\-_+]*)",
    re.MULTILINE,
)


class DependencyScanner(BaseScanner):
    """Checks requirements files against a local vulnerability database."""

    def __init__(self, advisory_db_path: Path | None = None) -> None:
        super().__init__(name="dependency_scanner")
        default_db = Path(__file__).resolve().parents[1] / "data" / "vulnerability_db.json"
        self._db_path = advisory_db_path or default_db
        self._advisories = self._load_advisories()

    def scan(self, repo_path: Path) -> list[Finding]:
        dependencies = self._collect_dependencies(repo_path)
        findings: list[Finding] = []

        for package, version, source_file in dependencies:
            for advisory in self._advisories:
                if advisory["package"].lower() != package.lower():
                    continue
                if self._is_vulnerable(version, advisory.get("affected_versions", [])):
                    findings.append(
                        Finding(
                            title=f"Vulnerable Dependency: {package} {version}",
                            description=advisory["description"],
                            severity=Severity(advisory.get("severity", "medium")),
                            category=FindingCategory.DEPENDENCY,
                            file_path=source_file,
                            line_number=1,
                            code_snippet=f"{package}=={version}",
                            source_scanner=self.name,
                            cwe_id=advisory.get("cwe_id"),
                            confidence=0.95,
                        )
                    )

        return findings

    def _load_advisories(self) -> list[dict[str, object]]:
        if not self._db_path.exists():
            return []
        return json.loads(self._db_path.read_text(encoding="utf-8"))

    def _collect_dependencies(self, repo_path: Path) -> list[tuple[str, str, str]]:
        deps: list[tuple[str, str, str]] = []

        for req_file in repo_path.rglob("requirements*.txt"):
            if any(part in {".venv", "venv", "node_modules"} for part in req_file.parts):
                continue
            rel = str(req_file.relative_to(repo_path)).replace("\\", "/")
            for package, version in self._parse_requirements(req_file.read_text(encoding="utf-8")):
                deps.append((package, version, rel))

        pyproject = repo_path / "pyproject.toml"
        if pyproject.exists():
            text = pyproject.read_text(encoding="utf-8")
            for package, version in self._parse_pyproject_dependencies(text):
                deps.append((package, version, "pyproject.toml"))

        return deps

    @staticmethod
    def _parse_requirements(text: str) -> list[tuple[str, str]]:
        packages: list[tuple[str, str]] = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            match = REQUIREMENT_PATTERN.match(line)
            if match:
                packages.append((match.group(1), match.group(2)))
        return packages

    @staticmethod
    def _parse_pyproject_dependencies(text: str) -> list[tuple[str, str]]:
        packages: list[tuple[str, str]] = []
        in_dependencies = False
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if line == "dependencies = [":
                in_dependencies = True
                continue
            if in_dependencies and line == "]":
                break
            if not in_dependencies:
                continue
            match = re.match(r'"([a-zA-Z0-9_.\-]+)(?:>=|==|<=|~=)([^"]+)"', line)
            if match:
                packages.append((match.group(1), match.group(2)))
        return packages

    @staticmethod
    def _is_vulnerable(version: str, affected: list[str]) -> bool:
        if not affected:
            return False
        for rule in affected:
            if rule.startswith("<=") and DependencyScanner._lte(version, rule[2:].strip()):
                return True
            if rule.startswith("<") and DependencyScanner._lt(version, rule[1:].strip()):
                return True
            if rule == version:
                return True
        return False

    @staticmethod
    def _parse_version(value: str) -> tuple[int, ...]:
        parts: list[int] = []
        for chunk in re.split(r"[.\-]", value):
            if chunk.isdigit():
                parts.append(int(chunk))
        return tuple(parts) if parts else (0,)

    @classmethod
    def _lt(cls, left: str, right: str) -> bool:
        return cls._parse_version(left) < cls._parse_version(right)

    @classmethod
    def _lte(cls, left: str, right: str) -> bool:
        return cls._parse_version(left) <= cls._parse_version(right)
