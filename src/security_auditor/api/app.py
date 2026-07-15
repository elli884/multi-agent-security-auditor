"""FastAPI application for the Security Auditor REST API."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from security_auditor.models.report import AuditReport
from security_auditor.services.audit_service import AuditService

app = FastAPI(
    title="Security Code Auditor API",
    description="Multi-agent static security analysis for code repositories.",
    version="0.1.0",
)

_service = AuditService()


class AuditRequest(BaseModel):
    """Request body for triggering a local path audit."""

    repo_path: str = Field(..., description="Absolute or relative path to the repository.")


class GitHubAuditRequest(BaseModel):
    """Request body for auditing a public GitHub repository."""

    github_url: str = Field(..., description="GitHub repository URL or owner/repo slug.")
    branch: str | None = Field(default=None, description="Optional branch name.")


class HealthResponse(BaseModel):
    status: str
    version: str
    pipeline: list[str]


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(
        status="ok",
        version="0.1.0",
        pipeline=_service.orchestrator.pipeline,
    )


@app.post("/audit", response_model=AuditReport)
def audit_repository(request: AuditRequest) -> AuditReport:
    path = Path(request.repo_path).resolve()
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Path not found: {path}")
    if not path.is_dir():
        raise HTTPException(status_code=400, detail=f"Path is not a directory: {path}")

    try:
        return _service.audit(path)
    except Exception as exc:  # noqa: BLE001 - surface pipeline errors to API clients
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post("/audit/github", response_model=AuditReport)
def audit_github_repository(request: GitHubAuditRequest) -> AuditReport:
    try:
        return _service.audit_github(request.github_url, branch=request.branch)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 - surface pipeline errors to API clients
        raise HTTPException(status_code=500, detail=str(exc)) from exc


def create_app() -> FastAPI:
    """Factory for testability and ASGI servers."""
    return app
