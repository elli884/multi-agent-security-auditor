# Security Code Auditor

[![CI](https://github.com/elli884/multi-agent-security-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/elli884/multi-agent-security-auditor/actions/workflows/ci.yml)

A multi-agent security and quality auditing tool for Python and Java codebases. Includes a visual dashboard, OSS-calibrated patterns, CLI, API, and test suite.

## What it does

The auditor runs a three-agent pipeline on any local repository:

```
ScannerAgent  ->  AnalyzerAgent  ->  FixerAgent
```

| Agent | Responsibility |
|-------|----------------|
| **ScannerAgent** | Runs 6 scanners: secrets, Python OWASP, Java OWASP, OSS quality catalog, Bandit, dependencies |
| **AnalyzerAgent** | Deduplicates findings, adds risk context, boosts confidence from OSS prevalence |
| **FixerAgent** | Attaches actionable remediation steps and example fixes |

### Supported languages

| Language | Security | Quality / Design patterns | Static tool |
|----------|----------|-------------------------|-------------|
| **Python** | Yes | 20 OSS-calibrated rules | Bandit |
| **Java** | Yes | 20 OSS-calibrated rules | Regex + structural heuristics |

### Detected issue classes

- **Security:** secrets, injection, deserialization, command execution, weak crypto
- **Quality:** code smells (print, magic numbers, TODOs, raw generics)
- **Design:** god classes, mutable defaults, broken singleton patterns, public fields
- **Error handling:** empty catch, printStackTrace, broad Exception catch
- **Dependencies:** vulnerable packages (Python requirements/pyproject)

---

## What works well

- Scans **Python and Java** in the same run — recursively, no special folder layout needed
- **40 pattern rules** inspired by SonarQube, SpotBugs, PMD, and Bandit (tuned against metadata from ~487 popular repos)
- Two scores: a **risk score** for security and a **quality score** for maintainability
- Pipeline is split into scan → analyze → suggest fixes, so findings come with context, not just a raw hit list
- Same engine behind the **CLI**, **Streamlit dashboard**, and **REST API**
- Runs fully offline — no LLM key, same input → same output
- Easy to extend: implement `BaseScanner`, register it with `ScannerAgent`
- Ships with a small intentionally vulnerable sandbox for demos and self-checks

---

## Limitations

Useful for local checks and light CI, but **not** a drop-in for SonarQube, Checkmarx, or Snyk.

- Only Python and Java get real language rules — no JS, Go, Rust, C#, …
- Detection is mostly **regex / heuristics**, so you’ll see false positives (e.g. safe `Optional.get()`) and miss things when names don’t match English patterns (`mein_passwort` vs `password`)
- Secret scanning follows known shapes (`api_key`, `sk-`, `AKIA…`); odd custom names like `STRIPE_LIVE_KEY` can slip through
- Dependencies: only `requirements*.txt` and root `pyproject.toml` — no Maven/Gradle, no `poetry.lock`, no `package.json`
- Vulnerability DB is a tiny local snapshot (~5 Python packages), not live OSV/NVD
- Bandit covers Python only; Java relies on our own patterns (no SpotBugs/PMD bundled)
- Looks at the current tree only — secrets in old git history are invisible
- No taint / data-flow analysis (can’t follow user input through call chains)
- “God class” is a blunt line-/method-count heuristic
- Magic-number checks are noisy (HTTP codes, buffer sizes, …)
- GitHub clone in the dashboard works for **public** repos without a token

### Naming convention examples

| Your code | Detected? | Why |
|-----------|-----------|-----|
| `API_KEY = "sk-..."` | Yes | Matches secret pattern |
| `mein_geheimer_schluessel = "..."` | No | Pattern expects English keywords |
| `eval(user_input)` | Yes | Language construct, name-agnostic |
| `Runtime.getRuntime().exec(cmd)` | Yes | Java security pattern |
| `def fetch_user(id):` vs `def getUser(id):` | Same | Function names are irrelevant |

---

## Quick Start

### Prerequisites

- Python 3.11+
- [uv](https://docs.astral.sh/uv/) package manager

### Installation

```bash
git clone https://github.com/elli884/multi-agent-security-auditor.git
cd multi-agent-security-auditor
uv sync --dev
```

### Run the demo

```bash
uv run security-auditor demo
```

Audits `sandbox/vulnerable_app/` (Python + Java) and writes `reports/demo_audit.md`.

### Validate OSS pattern catalog

```bash
uv run python scripts/calibrate_patterns.py
```

### Audit your own project

```bash
uv run security-auditor audit /path/to/your/repo -o reports/audit.md -f markdown
```

### Visual dashboard

```bash
uv run streamlit run apps/dashboard/app.py
```

In the dashboard you can choose:
- **Local path**: audit a folder on your machine
- **GitHub URL**: clone a public repo and audit it (requires `git` in PATH)

Supported URL formats:
- `https://github.com/owner/repo`
- `https://github.com/owner/repo/tree/main`
- `owner/repo`

### REST API

```bash
uv run uvicorn security_auditor.api.app:app --reload --port 8000
```

---

## Project Structure

```
multi-agent-security-auditor/
├── src/security_auditor/
│   ├── agents/              # ScannerAgent, AnalyzerAgent, FixerAgent, Orchestrator
│   ├── scanners/            # Python, Java, Quality, Secret, Bandit, Dependency
│   ├── catalog/             # OSS pattern catalog loader
│   ├── data/
│   │   ├── oss_pattern_catalog.json   # 40 calibrated rules
│   │   ├── calibration_repos.json     # Reference repo metadata
│   │   └── vulnerability_db.json
│   ├── models/              # Finding, AuditReport, AuditMetrics
│   ├── services/            # AuditService, MetricsBuilder
│   ├── api/                 # FastAPI
│   └── cli.py
├── apps/dashboard/          # Streamlit UI
├── sandbox/vulnerable_app/  # Python + Java vulnerable samples
├── scripts/calibrate_patterns.py
└── tests/                   # 25+ automated tests
```

## Scoring model

| Score | Range | Meaning |
|-------|-------|---------|
| **Risk Score** | 0-100 (higher = worse) | Weighted security findings (Critical=25, High=15, ...) |
| **Quality Score** | 0-100 (higher = better) | Starts at 100, penalized by code smells, design issues, error handling |

Extended metrics in every report:
- Security vs. quality finding counts
- Per-language file and finding counts
- Category breakdown (security, code smell, design, error handling, dependency)
- Catalog pattern match count

## Commands Reference

| Command | Description |
|---------|-------------|
| `uv sync --dev` | Install dependencies |
| `uv run pytest` | Run full test suite |
| `uv run security-auditor demo` | Audit sandbox |
| `uv run security-auditor audit <path>` | Audit any repository |
| `uv run python scripts/calibrate_patterns.py` | Validate OSS catalog |
| `uv run streamlit run apps/dashboard/app.py` | Dashboard |
| `uv run uvicorn security_auditor.api.app:app --reload` | REST API |

## OSS Pattern Calibration Methodology

The catalog in `data/oss_pattern_catalog.json` was built by:

1. Extracting high-prevalence rules from **SonarQube**, **SpotBugs**, **PMD**, and **Bandit** rule sets
2. Cross-referencing with issue frequencies reported in studies of popular GitHub repositories
3. Mapping to a reference sample of **487 high-star Python/Java repos** (metadata in `calibration_repos.json`)
4. Assigning `prevalence: high|medium|low` to boost analyzer confidence for common issues

Patterns are metadata-calibrated, not generated by cloning and scanning 487 repos on every audit run. See Limitations above.

## Extending the tool

```python
from security_auditor.scanners.base import BaseScanner
from security_auditor.agents.scanner_agent import ScannerAgent
from security_auditor.agents.orchestrator import AuditOrchestrator

class MyScanner(BaseScanner):
    def scan(self, repo_path):
        return []

orchestrator = AuditOrchestrator(
    scanner_agent=ScannerAgent(scanners=[MyScanner(), ...])
)
```

## License

MIT
