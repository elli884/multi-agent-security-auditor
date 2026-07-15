"""Typer-based command-line interface."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from security_auditor.services.audit_service import AuditService

app = typer.Typer(
    name="security-auditor",
    help="Security Code Auditor: multi-agent static analysis.",
    add_completion=False,
)
console = Console()


def _default_sandbox() -> Path:
    return Path(__file__).resolve().parents[2] / "sandbox" / "vulnerable_app"


@app.command("audit")
def audit_command(
    repo_path: Path = typer.Argument(
        ...,
        help="Path to the repository or project directory to audit.",
        exists=True,
        file_okay=False,
        dir_okay=True,
        resolve_path=True,
    ),
    output: Optional[Path] = typer.Option(
        None,
        "--output",
        "-o",
        help="Write report to this file path.",
    ),
    fmt: str = typer.Option(
        "markdown",
        "--format",
        "-f",
        help="Report format: markdown, json, md.",
    ),
) -> None:
    """Run the security audit pipeline on a repository."""
    service = AuditService()

    with console.status("[bold green]Running security audit..."):
        if output:
            report = service.audit_and_export(repo_path, output, fmt=fmt)
            console.print(f"[green]Report written to[/green] {output}")
        else:
            report = service.audit(repo_path)

    _print_summary(report)


@app.command("demo")
def demo_command(
    output: Optional[Path] = typer.Option(
        None,
        "--output",
        "-o",
        help="Optional path for the demo report.",
    ),
) -> None:
    """Audit the bundled sandbox project with intentional vulnerabilities."""
    sandbox = _default_sandbox()
    if not sandbox.exists():
        console.print("[red]Sandbox not found.[/red] Expected at: " + str(sandbox))
        raise typer.Exit(code=1)

    console.print(Panel.fit(
        f"Auditing sandbox project:\n[bold]{sandbox}[/bold]",
        title="Demo Mode",
        border_style="cyan",
    ))

    service = AuditService()
    out = output or Path("reports/demo_audit.md")
    report = service.audit_and_export(sandbox, out, fmt="markdown")
    _print_summary(report)
    console.print(f"\n[green]Full report:[/green] {out.resolve()}")


@app.command("formats")
def formats_command() -> None:
    """List supported report export formats."""
    for fmt in AuditService.available_formats():
        console.print(f" - {fmt}")


def _print_summary(report: object) -> None:
    from security_auditor.models.report import AuditReport

    assert isinstance(report, AuditReport)

    table = Table(title="Audit Summary", show_header=True)
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="bold")

    table.add_row("Risk Score", f"{report.metrics.risk_score}/100")
    table.add_row("Quality Score", f"{report.metrics.quality_score}/100")
    table.add_row("Total Findings", str(report.severity_summary.total))
    table.add_row("Security / Quality", f"{report.metrics.security_findings} / {report.metrics.quality_findings}")
    langs = ", ".join(report.metrics.language_summary.languages_detected) or "none"
    table.add_row("Languages", langs)
    table.add_row("Critical", str(report.severity_summary.critical))
    table.add_row("High", str(report.severity_summary.high))
    table.add_row("Medium", str(report.severity_summary.medium))
    table.add_row("Files Scanned", str(report.files_scanned))
    table.add_row("Duration", f"{report.duration_seconds}s")
    table.add_row("Pipeline", " -> ".join(report.agents_pipeline))

    console.print(table)

    if report.top_findings:
        console.print("\n[bold]Top Findings:[/bold]")
        for finding in report.top_findings:
            console.print(
                f"  [{finding.severity.value}] {finding.title} "
                f"({finding.file_path}:{finding.line_number})"
            )


if __name__ == "__main__":
    app()
