"""Shared utilities for scanner implementations."""

from __future__ import annotations

import re
from pathlib import Path

from security_auditor.models.enums import SupportedLanguage

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".pytest_cache",
    "dist",
    "build",
    ".mypy_cache",
    ".ruff_cache",
}

PYTHON_EXTENSIONS = {".py", ".pyw"}
JAVA_EXTENSIONS = {".java"}
TEXT_EXTENSIONS = PYTHON_EXTENSIONS | JAVA_EXTENSIONS | {
    ".env", ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".properties"
}


def detect_language(path: Path) -> SupportedLanguage:
    """Infer source language from file extension."""
    suffix = path.suffix.lower()
    if suffix in PYTHON_EXTENSIONS:
        return SupportedLanguage.PYTHON
    if suffix in JAVA_EXTENSIONS:
        return SupportedLanguage.JAVA
    return SupportedLanguage.UNKNOWN


def count_files_by_language(repo_path: Path) -> dict[str, int]:
    """Count Python and Java source files in a repository."""
    counts = {"python": 0, "java": 0}
    for path in iter_source_files(repo_path):
        lang = detect_language(path)
        if lang == SupportedLanguage.PYTHON:
            counts["python"] += 1
        elif lang == SupportedLanguage.JAVA:
            counts["java"] += 1
    return counts


def iter_source_files(
    repo_path: Path,
    extensions: set[str] | None = None,
) -> list[Path]:
    """Recursively collect analyzable files, skipping common noise directories."""
    allowed = extensions or TEXT_EXTENSIONS
    files: list[Path] = []

    for path in repo_path.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in allowed:
            files.append(path)

    return sorted(files)


def read_lines(path: Path) -> list[str]:
    """Read file lines with UTF-8 fallback."""
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def extract_snippet(lines: list[str], line_number: int, context: int = 2) -> str:
    """Extract a small code window around a line number (1-based)."""
    if not lines:
        return ""
    idx = max(line_number - 1, 0)
    start = max(idx - context, 0)
    end = min(idx + context + 1, len(lines))
    snippet_lines = []
    for i in range(start, end):
        prefix = ">>" if i == idx else "  "
        snippet_lines.append(f"{prefix} {i + 1:4d} | {lines[i]}")
    return "\n".join(snippet_lines)


def relative_path(repo_path: Path, file_path: Path) -> str:
    """Return a stable relative path string for reporting."""
    try:
        return str(file_path.relative_to(repo_path)).replace("\\", "/")
    except ValueError:
        return str(file_path).replace("\\", "/")


def find_pattern_matches(
    repo_path: Path,
    pattern: re.Pattern[str],
    extensions: set[str] | None = None,
) -> list[tuple[Path, int, str, str]]:
    """Return (path, line_no, line_text, match_text) for regex hits."""
    matches: list[tuple[Path, int, str, str]] = []
    for file_path in iter_source_files(repo_path, extensions):
        for line_no, line in enumerate(read_lines(file_path), start=1):
            hit = pattern.search(line)
            if hit:
                matches.append((file_path, line_no, line.strip(), hit.group(0)))
    return matches
