"""Shared test fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

SANDBOX_PATH = Path(__file__).resolve().parents[1] / "sandbox" / "vulnerable_app"


@pytest.fixture
def sandbox_path() -> Path:
    assert SANDBOX_PATH.exists(), f"Sandbox missing at {SANDBOX_PATH}"
    return SANDBOX_PATH


@pytest.fixture
def audit_service():
    from security_auditor.services.audit_service import AuditService

    return AuditService()
