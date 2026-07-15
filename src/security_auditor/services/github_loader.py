"""Clone public GitHub repositories for remote auditing."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Self

GITHUB_HOSTS = {"github.com", "www.github.com"}

PARSE_PATTERNS = [
    re.compile(
        r"^(?:https?://)?(?:www\.)?github\.com/(?P<owner>[\w.-]+)/(?P<repo>[\w.-]+?)(?:\.git)?(?:/)?$"
    ),
    re.compile(
        r"^(?:https?://)?(?:www\.)?github\.com/(?P<owner>[\w.-]+)/(?P<repo>[\w.-]+?)"
        r"/tree/(?P<branch>[^/]+)(?:/.*)?$"
    ),
    re.compile(r"^git@github\.com:(?P<owner>[\w.-]+)/(?P<repo>[\w.-]+?)(?:\.git)?$"),
]


@dataclass(frozen=True)
class GitHubRepoRef:
    """Parsed reference to a GitHub repository."""

    owner: str
    repo: str
    branch: str | None = None

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.repo}"

    @property
    def clone_url(self) -> str:
        return f"https://github.com/{self.owner}/{self.repo}.git"


@dataclass(frozen=True)
class CloneResult:
    """Result of cloning a GitHub repository."""

    repo_ref: GitHubRepoRef
    local_path: Path
    source_url: str


class GitHubLoader:
    """Fetches GitHub repositories via shallow git clone."""

    def __init__(self, work_dir: Path | None = None) -> None:
        self._work_dir = work_dir
        self._temp_dir: tempfile.TemporaryDirectory[str] | None = None
        self._managed_paths: list[Path] = []

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.cleanup()

    def parse_url(self, url: str, branch: str | None = None) -> GitHubRepoRef:
        """Parse a GitHub URL or slug into owner, repo, and optional branch."""
        cleaned = url.strip()
        if not cleaned:
            raise ValueError("GitHub URL is empty.")

        if re.fullmatch(r"[\w.-]+/[\w.-]+", cleaned):
            owner, repo = cleaned.split("/", maxsplit=1)
            return GitHubRepoRef(owner=owner, repo=repo.removesuffix(".git"), branch=branch)

        for pattern in PARSE_PATTERNS:
            match = pattern.match(cleaned)
            if match:
                groups = match.groupdict()
                parsed_branch = groups.get("branch") or branch
                return GitHubRepoRef(
                    owner=groups["owner"],
                    repo=groups["repo"].removesuffix(".git"),
                    branch=parsed_branch,
                )

        raise ValueError(
            f"Unsupported GitHub URL: {url}. "
            "Use https://github.com/owner/repo or owner/repo."
        )

    def clone(self, url: str, branch: str | None = None) -> CloneResult:
        """Clone a public GitHub repository and return the local path."""
        repo_ref = self.parse_url(url, branch=branch)
        target_parent = self._ensure_work_dir()
        target_path = target_parent / f"{repo_ref.owner}_{repo_ref.repo}"

        if target_path.exists():
            shutil.rmtree(target_path, ignore_errors=True)

        cmd = [
            "git",
            "clone",
            "--depth",
            "1",
            "--single-branch",
        ]
        if repo_ref.branch:
            cmd.extend(["--branch", repo_ref.branch])
        cmd.extend([repo_ref.clone_url, str(target_path)])

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=300,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(
                "git is not installed or not available in PATH."
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"Timed out cloning {repo_ref.slug}.") from exc

        if result.returncode != 0:
            stderr = (result.stderr or result.stdout or "unknown git error").strip()
            raise RuntimeError(f"Failed to clone {repo_ref.slug}: {stderr}")

        if not target_path.exists():
            raise RuntimeError(f"Clone finished but path is missing: {target_path}")

        self._managed_paths.append(target_path)
        return CloneResult(repo_ref=repo_ref, local_path=target_path, source_url=url)

    def cleanup(self) -> None:
        """Remove cloned repositories and temporary directories."""
        for path in self._managed_paths:
            shutil.rmtree(path, ignore_errors=True)
        self._managed_paths.clear()

        if self._temp_dir is not None:
            self._temp_dir.cleanup()
            self._temp_dir = None

    def _ensure_work_dir(self) -> Path:
        if self._work_dir is not None:
            self._work_dir.mkdir(parents=True, exist_ok=True)
            return self._work_dir

        if self._temp_dir is None:
            self._temp_dir = tempfile.TemporaryDirectory(prefix="security_auditor_")
        return Path(self._temp_dir.name)
