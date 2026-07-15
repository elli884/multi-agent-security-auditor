"""Tests for individual scanners."""

from pathlib import Path

from security_auditor.scanners.dependency_scanner import DependencyScanner
from security_auditor.scanners.pattern_scanner import PatternScanner
from security_auditor.scanners.secret_scanner import SecretScanner


def test_secret_scanner_finds_hardcoded_credentials(sandbox_path: Path) -> None:
    scanner = SecretScanner()
    findings = scanner.scan(sandbox_path)
    titles = [f.title for f in findings]
    assert any("AWS" in t for t in titles)
    assert any("API Key" in t or "OpenAI" in t for t in titles)
    assert any("Password" in t for t in titles)


def test_pattern_scanner_finds_owasp_patterns(sandbox_path: Path) -> None:
    scanner = PatternScanner()
    findings = scanner.scan(sandbox_path)
    titles = " ".join(f.title for f in findings)
    assert "eval" in titles.lower()
    assert "pickle" in titles.lower()
    assert "shell=True" in titles or "Subprocess" in titles
    assert "SQL" in titles or "MD5" in titles


def test_dependency_scanner_finds_vulnerable_packages(sandbox_path: Path) -> None:
    scanner = DependencyScanner()
    findings = scanner.scan(sandbox_path)
    packages = {f.title for f in findings}
    assert any("django" in p.lower() for p in packages)
    assert any("requests" in p.lower() for p in packages)
