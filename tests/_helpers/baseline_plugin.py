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

    stats: dict[str, list[dict[str, Any]]] = {}
    for outcome, reports in terminalreporter.stats.items():
        if outcome in {"", "warnings"}:
            continue
        bucket = []
        for r in reports:
            nodeid = getattr(r, "nodeid", str(r))
            longrepr = getattr(r, "longreprtext", "") or str(getattr(r, "longrepr", "") or "")
            wasxfail = getattr(r, "wasxfail", None)
            entry = {"nodeid": nodeid}
            if wasxfail:
                entry["xfail_reason"] = wasxfail
            if longrepr and outcome in {"failed", "error"}:
                # Trim to keep the baseline small.
                entry["longrepr"] = longrepr[:400]
            bucket.append(entry)
        stats[outcome] = bucket

    summary = {
        "exit_status": exitstatus,
        "counts": {k: len(v) for k, v in stats.items()},
        "tests": stats,
    }

    Path(out_path).write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    terminalreporter.write_line(f"\n[baseline] wrote {out_path}")
