"""Service layer exports."""

__all__ = ["AuditService", "MetricsBuilder"]


def __getattr__(name: str):
    if name == "AuditService":
        from security_auditor.services.audit_service import AuditService

        return AuditService
    if name == "MetricsBuilder":
        from security_auditor.services.metrics_builder import MetricsBuilder

        return MetricsBuilder
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
