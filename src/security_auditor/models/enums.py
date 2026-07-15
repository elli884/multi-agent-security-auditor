"""Enumeration types for security audit findings."""

from enum import Enum


class Severity(str, Enum):
    """Severity level aligned with common vulnerability scoring."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def score(self) -> int:
        """Numeric score used for sorting and dashboard charts."""
        return {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }[self]


class SupportedLanguage(str, Enum):
    """Languages supported by the audit pipeline."""

    PYTHON = "python"
    JAVA = "java"
    UNKNOWN = "unknown"


class FindingCategory(str, Enum):
    """High-level OWASP-oriented and quality finding categories."""

    SECRET_EXPOSURE = "secret_exposure"
    INJECTION = "injection"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    BROKEN_AUTH = "broken_auth"
    SENSITIVE_DATA = "sensitive_data"
    DEPENDENCY = "dependency"
    CRYPTOGRAPHY = "cryptography"
    COMMAND_INJECTION = "command_injection"
    CODE_QUALITY = "code_quality"
    CODE_SMELL = "code_smell"
    DESIGN_ANTI_PATTERN = "design_anti_pattern"
    ERROR_HANDLING = "error_handling"
    CONFIGURATION = "configuration"

    @property
    def is_security(self) -> bool:
        return self in {
            FindingCategory.SECRET_EXPOSURE,
            FindingCategory.INJECTION,
            FindingCategory.INSECURE_DESERIALIZATION,
            FindingCategory.BROKEN_AUTH,
            FindingCategory.SENSITIVE_DATA,
            FindingCategory.DEPENDENCY,
            FindingCategory.CRYPTOGRAPHY,
            FindingCategory.COMMAND_INJECTION,
            FindingCategory.CONFIGURATION,
        }


class AgentRole(str, Enum):
    """Roles in the multi-agent audit pipeline."""

    SCANNER = "scanner"
    ANALYZER = "analyzer"
    FIXER = "fixer"
    ORCHESTRATOR = "orchestrator"
