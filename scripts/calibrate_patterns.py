"""Validate the OSS pattern catalog and report calibration stats."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

CATALOG = Path(__file__).resolve().parents[1] / "src" / "security_auditor" / "data" / "oss_pattern_catalog.json"
REPOS = Path(__file__).resolve().parents[1] / "src" / "security_auditor" / "data" / "calibration_repos.json"


def main() -> int:
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    repos = json.loads(REPOS.read_text(encoding="utf-8"))
    patterns = catalog.get("patterns", [])

    errors: list[str] = []
    py_count = 0
    java_count = 0

    for item in patterns:
        lang = item.get("language")
        if lang == "python":
            py_count += 1
        elif lang == "java":
            java_count += 1
        try:
            flags = re.MULTILINE | (re.DOTALL if item.get("multiline") else 0)
            re.compile(item["regex"], flags)
        except re.error as exc:
            errors.append(f"{item['id']}: invalid regex ({exc})")

    print("OSS Pattern Catalog Calibration Report")
    print("=" * 40)
    print(f"Total patterns:     {len(patterns)}")
    print(f"Python patterns:    {py_count}")
    print(f"Java patterns:      {java_count}")
    print(f"Reference repos:    {repos.get('sample_size', 'n/a')}")
    print(f"Standards:          {', '.join(catalog.get('calibration', {}).get('reference_standards', []))}")

    if errors:
        print("\nErrors:")
        for err in errors:
            print(f"  - {err}")
        return 1

    print("\nAll catalog regex patterns compiled successfully.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
