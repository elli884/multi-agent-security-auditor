"""Fixer agent. Generates actionable remediation guidance."""

from __future__ import annotations

from dataclasses import dataclass

from security_auditor.agents.analyzer_agent import AnalysisResult
from security_auditor.agents.base import BaseAgent
from security_auditor.models.enums import AgentRole, FindingCategory
from security_auditor.models.finding import Finding, FixSuggestion

FIX_PLAYBOOK: dict[FindingCategory, FixSuggestion] = {
    FindingCategory.SECRET_EXPOSURE: FixSuggestion(
        summary="Remove the secret from source code and rotate credentials.",
        detailed_steps=[
            "Revoke and rotate the exposed credential immediately.",
            "Store secrets in environment variables or a secret manager (e.g. Vault, AWS SM).",
            "Add pre-commit hooks and CI secret scanning to prevent recurrence.",
            "Audit git history and purge leaked secrets if necessary.",
        ],
        example_code=(
            "import os\n"
            "api_key = os.environ['API_KEY']  # load from environment\n"
        ),
        references=["https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password"],
    ),
    FindingCategory.INJECTION: FixSuggestion(
        summary="Use parameterized queries and avoid dynamic code execution.",
        detailed_steps=[
            "Replace string-built SQL with parameterized statements.",
            "Validate and sanitize all external input.",
            "Apply least-privilege database permissions.",
        ],
        example_code=(
            "cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))\n"
        ),
        references=["https://owasp.org/www-community/attacks/SQL_Injection"],
    ),
    FindingCategory.COMMAND_INJECTION: FixSuggestion(
        summary="Avoid shell invocation; pass arguments as a list.",
        detailed_steps=[
            "Set shell=False in subprocess calls.",
            "Use allow-lists for permitted commands and arguments.",
            "Never pass raw user input into shell commands.",
        ],
        example_code=(
            "subprocess.run(['ls', '-la', safe_path], shell=False, check=True)\n"
        ),
        references=["https://owasp.org/www-community/attacks/Command_Injection"],
    ),
    FindingCategory.INSECURE_DESERIALIZATION: FixSuggestion(
        summary="Do not deserialize untrusted data with pickle or yaml.load.",
        detailed_steps=[
            "Replace pickle with JSON or protobuf for untrusted payloads.",
            "Use yaml.safe_load instead of yaml.load.",
            "Validate schema before processing serialized input.",
        ],
        example_code="data = json.loads(payload)  # prefer JSON for untrusted input\n",
        references=["https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data"],
    ),
    FindingCategory.DEPENDENCY: FixSuggestion(
        summary="Upgrade the vulnerable dependency to a patched version.",
        detailed_steps=[
            "Identify the minimum safe version from the advisory.",
            "Update requirements.txt or pyproject.toml.",
            "Run your test suite and redeploy.",
            "Enable automated dependency scanning in CI.",
        ],
        example_code="pip install --upgrade <package>\n",
        references=["https://owasp.org/www-project-top-ten/"],
    ),
    FindingCategory.CRYPTOGRAPHY: FixSuggestion(
        summary="Use modern cryptographic primitives and enable TLS verification.",
        detailed_steps=[
            "Replace MD5/SHA1 with SHA-256 or stronger for security use cases.",
            "Never disable TLS certificate verification in production.",
            "Use established libraries and keep them updated.",
        ],
        example_code="hashlib.sha256(data).hexdigest()\n",
        references=["https://owasp.org/www-project-cryptographic-storage-cheat-sheet/"],
    ),
    FindingCategory.CONFIGURATION: FixSuggestion(
        summary="Harden production configuration and disable debug features.",
        detailed_steps=[
            "Set DEBUG=False in production environments.",
            "Use separate configuration profiles for dev/staging/prod.",
            "Restrict error detail exposure to authenticated admins only.",
        ],
        example_code="DEBUG = os.getenv('DEBUG', 'false').lower() == 'true'\n",
        references=["https://owasp.org/www-project-secure-headers/"],
    ),
    FindingCategory.CODE_SMELL: FixSuggestion(
        summary="Refactor to improve readability and long-term maintainability.",
        detailed_steps=[
            "Extract constants and name magic numbers.",
            "Replace print/console output with structured logging.",
            "Add linting rules (Ruff, PMD, SonarQube) to CI to prevent regression.",
        ],
        references=["https://rules.sonarsource.com/"],
    ),
    FindingCategory.DESIGN_ANTI_PATTERN: FixSuggestion(
        summary="Refactor toward smaller, focused classes and explicit dependencies.",
        detailed_steps=[
            "Split oversized classes/modules by responsibility (SRP).",
            "Replace globals and public mutable fields with injected dependencies.",
            "Add unit tests around extracted components.",
        ],
        references=["https://refactoring.guru/refactoring/smells"],
    ),
    FindingCategory.ERROR_HANDLING: FixSuggestion(
        summary="Handle exceptions explicitly without swallowing failures.",
        detailed_steps=[
            "Catch specific exception types instead of bare except/Exception.",
            "Log errors with context and propagate when callers must react.",
            "Never leave empty catch blocks in production code.",
        ],
        example_code="except ValueError as exc:\n    logger.exception('Invalid input')\n    raise\n",
        references=["https://owasp.org/www-community/Improper_Error_Handling"],
    ),
}

DEFAULT_FIX = FixSuggestion(
    summary="Review the flagged code path and apply defense-in-depth controls.",
    detailed_steps=[
        "Confirm exploitability in your deployment context.",
        "Add automated tests covering the fix.",
        "Document the remediation in your security changelog.",
    ],
    references=["https://owasp.org/www-project-top-ten/"],
)


@dataclass
class FixerResult:
    """Findings with remediation guidance attached."""

    analysis_result: AnalysisResult
    findings: list[Finding]


class FixerAgent(BaseAgent[AnalysisResult, FixerResult]):
    """Attaches category-specific fix suggestions to each finding."""

    def __init__(self) -> None:
        super().__init__(role=AgentRole.FIXER)

    def run(self, payload: AnalysisResult) -> FixerResult:
        fixed_findings = [self._attach_fix(finding) for finding in payload.findings]
        return FixerResult(analysis_result=payload, findings=fixed_findings)

    def _attach_fix(self, finding: Finding) -> Finding:
        fix = FIX_PLAYBOOK.get(finding.category, DEFAULT_FIX)

        if finding.category == FindingCategory.SECRET_EXPOSURE:
            fix = fix.model_copy(
                update={
                    "detailed_steps": fix.detailed_steps + [
                        f"Specific location: {finding.file_path}:{finding.line_number}",
                    ]
                }
            )

        if finding.category == FindingCategory.DEPENDENCY:
            fix = fix.model_copy(
                update={
                    "summary": f"Upgrade dependency flagged in {finding.file_path}.",
                }
            )

        return finding.with_fix(fix)
