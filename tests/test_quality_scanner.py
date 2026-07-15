"""Tests for OSS-calibrated quality scanner."""

from pathlib import Path

from security_auditor.catalog.pattern_catalog import PatternCatalog
from security_auditor.scanners.quality_scanner import QualityScanner


def test_catalog_loads_patterns() -> None:
    catalog = PatternCatalog()
    patterns = catalog.patterns
    assert len(patterns) >= 40
    langs = {p.language.value for p in patterns}
    assert "python" in langs
    assert "java" in langs


def test_quality_scanner_finds_python_smells(sandbox_path: Path) -> None:
    scanner = QualityScanner()
    findings = scanner.scan(sandbox_path)
    py_findings = [f for f in findings if f.language and f.language.value == "python"]
    assert len(py_findings) > 0
    assert any(f.pattern_id for f in findings)


def test_quality_scanner_finds_java_smells(sandbox_path: Path) -> None:
    scanner = QualityScanner()
    findings = scanner.scan(sandbox_path)
    java_findings = [f for f in findings if f.language and f.language.value == "java"]
    assert len(java_findings) > 0
    categories = {f.category.value for f in java_findings}
    assert "code_smell" in categories or "error_handling" in categories
