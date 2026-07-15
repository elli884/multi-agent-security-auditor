"""Streamlit dashboard for visual security audit results."""

from __future__ import annotations

from pathlib import Path

import streamlit as st

from security_auditor.models.enums import Severity
from security_auditor.models.report import AuditReport
from security_auditor.services.audit_service import AuditService

SEVERITY_COLORS = {
    Severity.CRITICAL: "#dc2626",
    Severity.HIGH: "#ea580c",
    Severity.MEDIUM: "#ca8a04",
    Severity.LOW: "#2563eb",
    Severity.INFO: "#6b7280",
}


def _default_sandbox() -> Path:
    return Path(__file__).resolve().parents[1] / "sandbox" / "vulnerable_app"


def _render_report(report: AuditReport) -> None:
    st.success(f"Audit completed in {report.duration_seconds}s")

    if report.metadata.get("source_type") == "github":
        st.info(
            f"GitHub repo: **{report.metadata.get('github_slug', 'n/a')}** "
            f"(branch: `{report.metadata.get('github_branch', 'default')}`)"
        )

    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Risk Score", f"{report.metrics.risk_score}/100")
    m2.metric("Quality Score", f"{report.metrics.quality_score}/100")
    m3.metric("Total Findings", report.severity_summary.total)
    m4.metric("Security", report.metrics.security_findings)
    m5.metric("Quality", report.metrics.quality_findings)

    lang = ", ".join(report.metrics.language_summary.languages_detected) or "none"
    st.caption(
        f"Languages: {lang} | Python: {report.metrics.language_summary.python_files} files | "
        f"Java: {report.metrics.language_summary.java_files} files | "
        f"Catalog rules matched: {report.metrics.catalog_patterns_matched}"
    )

    left, right = st.columns([1, 2])

    with left:
        st.subheader("Category Breakdown")
        cat = report.metrics.category_summary
        cat_chart = {
            k: v
            for k, v in {
                "Security": cat.security,
                "Code smell": cat.code_smell,
                "Design": cat.design_anti_pattern,
                "Error handling": cat.error_handling,
                "Dependency": cat.dependency,
            }.items()
            if v > 0
        }
        if cat_chart:
            st.bar_chart(cat_chart)

        st.subheader("Severity Breakdown")
        chart_data = {
            s.value.capitalize(): getattr(report.severity_summary, s.value)
            for s in Severity
            if getattr(report.severity_summary, s.value) > 0
        }
        if chart_data:
            st.bar_chart(chart_data)
        else:
            st.info("No findings. Clean scan.")

        st.subheader("Agent Pipeline")
        for agent in report.agents_pipeline:
            st.markdown(f"- `{agent}`")
        st.caption("Scanners: " + ", ".join(report.scanners_used))

    with right:
        st.subheader("Findings")
        if not report.findings:
            st.info("No security issues detected.")
        else:
            for finding in report.sorted_findings():
                color = SEVERITY_COLORS.get(finding.severity, "#6b7280")
                with st.expander(
                    f"[{finding.severity.value.upper()}] {finding.title} - "
                    f"{finding.file_path}:{finding.line_number}",
                    expanded=finding.severity in {Severity.CRITICAL, Severity.HIGH},
                ):
                    lang = finding.language.value if finding.language else "python"
                    st.markdown(
                        f"**Category:** {finding.category.value} · "
                        f"**Language:** {lang} · "
                        f"**Scanner:** {finding.source_scanner} · "
                        f"**Confidence:** {finding.confidence:.0%}"
                    )
                    st.markdown(f":{color}[{finding.description}]")
                    if finding.explanation:
                        st.markdown("**Analyzer explanation**")
                        st.info(finding.explanation)
                    if finding.code_snippet:
                        st.markdown("**Code snippet**")
                        st.code(finding.code_snippet, language=lang)
                    if finding.fix_suggestion:
                        fix = finding.fix_suggestion
                        st.markdown("**Fix suggestion**")
                        st.warning(fix.summary)
                        for step in fix.detailed_steps:
                            st.markdown(f"- {step}")
                        if fix.example_code:
                            st.code(fix.example_code, language="python")


def main() -> None:
    st.set_page_config(
        page_title="Security Code Auditor",
        page_icon=":shield:",
        layout="wide",
    )

    st.title("Security Code Auditor")
    st.markdown(
        "Multi-agent pipeline: **Scanner -> Analyzer -> Fixer**  \n"
        "Supports **Python** and **Java**: local folders or public GitHub URLs."
    )

    source_mode = st.radio(
        "Source",
        options=["Local path", "GitHub URL"],
        horizontal=True,
    )

    github_url = ""
    branch = ""
    repo_path = ""

    if source_mode == "Local path":
        repo_path = st.text_input(
            "Repository path",
            value=str(_default_sandbox()),
            placeholder="C:/projects/my-app",
        )
    else:
        github_url = st.text_input(
            "GitHub URL",
            placeholder="https://github.com/pallets/flask",
        )
        branch = st.text_input(
            "Branch (optional)",
            placeholder="main",
            help="Leave empty to use the repository default branch.",
        )
        st.caption("Public repositories only. Requires git in PATH.")

    col1, _ = st.columns([1, 4])
    with col1:
        run_audit = st.button("Run Audit", type="primary", use_container_width=True)

    if not run_audit:
        return

    service = AuditService()

    try:
        if source_mode == "GitHub URL":
            if not github_url.strip():
                st.error("Please enter a GitHub URL.")
                return
            with st.spinner("Cloning repository and running audit..."):
                report = service.audit_github(
                    github_url.strip(),
                    branch=branch.strip() or None,
                )
        else:
            path = Path(repo_path)
            if not path.exists():
                st.error(f"Path does not exist: {repo_path}")
                return
            with st.spinner("Running security audit..."):
                report = service.audit(path)
    except ValueError as exc:
        st.error(str(exc))
        return
    except RuntimeError as exc:
        st.error(str(exc))
        return

    _render_report(report)


if __name__ == "__main__":
    main()
