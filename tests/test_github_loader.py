"""Tests for GitHub URL parsing and cloning."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from security_auditor.services.github_loader import GitHubLoader


@pytest.mark.parametrize(
    "url,owner,repo,branch",
    [
        ("https://github.com/pallets/flask", "pallets", "flask", None),
        ("https://github.com/pallets/flask.git", "pallets", "flask", None),
        ("pallets/flask", "pallets", "flask", None),
        ("https://github.com/pallets/flask/tree/main", "pallets", "flask", "main"),
        ("git@github.com:django/django.git", "django", "django", None),
    ],
)
def test_parse_github_urls(url: str, owner: str, repo: str, branch: str | None) -> None:
    loader = GitHubLoader()
    ref = loader.parse_url(url)
    assert ref.owner == owner
    assert ref.repo == repo
    assert ref.branch == branch
    assert ref.clone_url == f"https://github.com/{owner}/{repo}.git"


def test_parse_url_rejects_invalid() -> None:
    loader = GitHubLoader()
    with pytest.raises(ValueError):
        loader.parse_url("https://gitlab.com/user/repo")


@patch("security_auditor.services.github_loader.subprocess.run")
def test_clone_invokes_git(mock_run: MagicMock, tmp_path: Path) -> None:
    mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")

    def fake_clone(cmd, **kwargs):
        target = Path(cmd[-1])
        target.mkdir(parents=True)
        (target / "app.py").write_text("print('ok')\n", encoding="utf-8")
        return MagicMock(returncode=0, stdout="", stderr="")

    mock_run.side_effect = fake_clone

    loader = GitHubLoader(work_dir=tmp_path)
    result = loader.clone("https://github.com/example/demo")

    assert result.local_path.exists()
    assert result.repo_ref.slug == "example/demo"
    mock_run.assert_called_once()
    args = mock_run.call_args.args[0]
    assert args[0] == "git"
    assert "clone" in args


@patch("security_auditor.services.audit_service.GitHubLoader")
def test_audit_github_sets_metadata(mock_loader_cls: MagicMock) -> None:
    from security_auditor.services.audit_service import AuditService

    clone_path = Path(__file__).resolve().parents[1] / "sandbox" / "vulnerable_app"
    mock_loader = MagicMock()
    mock_loader.__enter__.return_value = mock_loader
    mock_loader.clone.return_value = MagicMock(
        repo_ref=MagicMock(slug="owner/repo", branch="main"),
        local_path=clone_path,
        source_url="https://github.com/owner/repo",
    )
    mock_loader_cls.return_value = mock_loader

    report = AuditService().audit_github("https://github.com/owner/repo")
    assert report.metadata["source_type"] == "github"
    assert report.metadata["github_slug"] == "owner/repo"
    assert report.repo_path == "https://github.com/owner/repo"
