"""JSON report exporter."""

from __future__ import annotations

import json

from security_auditor.models.report import AuditReport
from security_auditor.reporters.base import BaseReporter


class JSONReporter(BaseReporter):
    """Serializes audit reports as JSON."""

    def __init__(self) -> None:
        super().__init__(name="json")

    def render(self, report: AuditReport) -> str:
        return json.dumps(
            report.model_dump(mode="json"),
            indent=2,
            ensure_ascii=False,
        )
