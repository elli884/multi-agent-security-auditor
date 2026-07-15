"""Tests for Java security scanner."""

from pathlib import Path

from security_auditor.scanners.java_pattern_scanner import JavaPatternScanner


def test_java_scanner_finds_security_issues(sandbox_path: Path) -> None:
    scanner = JavaPatternScanner()
    findings = scanner.scan(sandbox_path)
    titles = " ".join(f.title for f in findings)
    assert "Runtime.exec" in titles or "Command" in titles
    assert "SQL" in titles or "Deserialization" in titles or "JDBC" in titles


def test_java_scanner_supports_java_only_repo(sandbox_path: Path) -> None:
    scanner = JavaPatternScanner()
    assert scanner.supports(sandbox_path)
