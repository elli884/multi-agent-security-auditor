"""Tests for the FastAPI REST API."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from security_auditor.api.app import create_app


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app())


def test_health_endpoint(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert "ScannerAgent" in data["pipeline"]


def test_audit_endpoint(sandbox_path: Path, client: TestClient) -> None:
    response = client.post("/audit", json={"repo_path": str(sandbox_path)})
    assert response.status_code == 200
    data = response.json()
    assert data["severity_summary"]["total"] > 0
    assert len(data["findings"]) > 0
    assert data["metrics"]["language_summary"]["java_files"] >= 2


def test_audit_endpoint_missing_path(client: TestClient) -> None:
    response = client.post("/audit", json={"repo_path": "/nonexistent/path/xyz"})
    assert response.status_code == 404
