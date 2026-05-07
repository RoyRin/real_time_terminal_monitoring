"""Pytest plugin: write a baseline.json summary of pass/xfail/skip counts.

CI compares this against the committed baseline to surface:
  - any expected-fail test that newly passes (xpassed -> bug got fixed),
  - any new failures that aren't documented.

Loaded by `make test-baseline` via `-p tests._helpers.baseline_plugin
--baseline-output=tests/baseline.json`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--baseline-output",
        action="store",
        default=None,
        help="Path to write the baseline JSON summary.",
    )


def pytest_terminal_summary(terminalreporter, exitstatus, config) -> None:
    out_path = config.getoption("--baseline-output")
    if not out_path:
        return

    counts: dict[str, int] = {}
    all_tests: list[dict[str, Any]] = []

    for outcome, reports in terminalreporter.stats.items():
        if outcome in {"", "warnings"}:
            continue
        counts[outcome] = len(reports)
        for r in reports:
            nodeid = getattr(r, "nodeid", str(r))
            entry: dict[str, Any] = {"nodeid": nodeid, "outcome": outcome}
            wasxfail = getattr(r, "wasxfail", None)
            if wasxfail:
                entry["xfail_reason"] = wasxfail
            all_tests.append(entry)

    # Sort by nodeid ascending for deterministic byte-match
    all_tests.sort(key=lambda e: e["nodeid"])

    summary = {
        "counts": counts,
        "tests": all_tests,
    }

    Path(out_path).write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    terminalreporter.write_line(f"\n[baseline] wrote {out_path}")
