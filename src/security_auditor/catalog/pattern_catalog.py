"""Load and query the OSS-calibrated anti-pattern catalog."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from security_auditor.models.enums import FindingCategory, Severity, SupportedLanguage

CATALOG_PATH = Path(__file__).resolve().parents[1] / "data" / "oss_pattern_catalog.json"


@dataclass(frozen=True)
class PatternDefinition:
    """A single rule from the OSS pattern catalog."""

    id: str
    language: SupportedLanguage
    title: str
    regex: re.Pattern[str]
    multiline: bool
    severity: Severity
    category: FindingCategory
    description: str
    fix_hint: str
    prevalence: str
    cwe_id: str | None
    sources: tuple[str, ...]


class PatternCatalog:
    """Provides access to calibrated OSS anti-patterns."""

    def __init__(self, catalog_path: Path | None = None) -> None:
        self._path = catalog_path or CATALOG_PATH
        self._patterns: list[PatternDefinition] = []
        self._calibration_meta: dict[str, object] = {}
        self._load()

    @property
    def patterns(self) -> list[PatternDefinition]:
        return list(self._patterns)

    @property
    def calibration_meta(self) -> dict[str, object]:
        return dict(self._calibration_meta)

    def for_language(self, language: SupportedLanguage) -> list[PatternDefinition]:
        return [p for p in self._patterns if p.language == language]

    def _load(self) -> None:
        if not self._path.exists():
            return

        payload = json.loads(self._path.read_text(encoding="utf-8"))
        self._calibration_meta = payload.get("calibration", {})
        flags = re.MULTILINE

        for item in payload.get("patterns", []):
            lang = SupportedLanguage(item["language"])
            multiline = bool(item.get("multiline", False))
            pattern_flags = flags | (re.DOTALL if multiline else 0)

            self._patterns.append(
                PatternDefinition(
                    id=item["id"],
                    language=lang,
                    title=item["title"],
                    regex=re.compile(item["regex"], pattern_flags),
                    multiline=multiline,
                    severity=Severity(item["severity"]),
                    category=FindingCategory(item["category"]),
                    description=item["description"],
                    fix_hint=item.get("fix_hint", ""),
                    prevalence=item.get("prevalence", "medium"),
                    cwe_id=item.get("cwe_id"),
                    sources=tuple(item.get("sources", [])),
                )
            )
