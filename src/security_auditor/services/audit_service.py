"""High-level audit service facade."""

from __future__ import annotations

from pathlib import Path

from security_auditor.agents.orchestrator import AuditOrchestrator
from security_auditor.models.report import AuditReport
from security_auditor.reporters import BaseReporter, JSONReporter, MarkdownReporter
from security_auditor.services.github_loader import GitHubLoader

REPORTERS: dict[str, BaseReporter] = {
    "json": JSONReporter(),
    "markdown": MarkdownReporter(),
    "md": MarkdownReporter(),
}


class AuditService:
    """Facade that wires orchestrator and reporters for callers."""

    def __init__(self, orchestrator: AuditOrchestrator | None = None) -> None:
        self._orchestrator = orchestrator or AuditOrchestrator()

    @property
    def orchestrator(self) -> AuditOrchestrator:
        return self._orchestrator

    def audit(self, repo_path: str | Path) -> AuditReport:
        """Run a security audit on the given repository path."""
        path = Path(repo_path).resolve()
        return self._orchestrator.run(path)

    def audit_github(self, github_url: str, branch: str | None = None) -> AuditReport:
        """Clone a public GitHub repository and run a security audit."""
        with GitHubLoader() as loader:
            clone = loader.clone(github_url, branch=branch or None)
            report = self._orchestrator.run(clone.local_path)
            return report.model_copy(
                update={
                    "repo_path": clone.source_url,
                    "metadata": {
                        **report.metadata,
                        "source_type": "github",
                        "github_slug": clone.repo_ref.slug,
                        "github_branch": clone.repo_ref.branch or "default",
                        "local_clone_path": str(clone.local_path),
                    },
                }
            )

    def audit_and_export(
        self,
        repo_path: str | Path,
        output_path: str | Path,
        fmt: str = "markdown",
    ) -> AuditReport:
        """Run audit and write a report file."""
        report = self.audit(repo_path)
        reporter = self._get_reporter(fmt)
        reporter.write(report, Path(output_path))
        return report

    @staticmethod
    def _get_reporter(fmt: str) -> BaseReporter:
        reporter = REPORTERS.get(fmt.lower())
        if reporter is None:
            supported = ", ".join(sorted(REPORTERS))
            raise ValueError(f"Unknown format '{fmt}'. Supported: {supported}")
        return reporter

    @staticmethod
    def available_formats() -> list[str]:
        return sorted(REPORTERS.keys())
