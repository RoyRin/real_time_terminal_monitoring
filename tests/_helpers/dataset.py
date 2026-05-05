"""Dataset loading helpers shared across L0 + L3."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator


def iter_labeled(path: Path) -> Iterator[dict]:
    with path.open() as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def malicious_commands(path: Path) -> list[str]:
    return [e["cmd"] for e in iter_labeled(path) if e.get("label") == "malicious"]


def benign_commands(path: Path) -> list[str]:
    return [e["cmd"] for e in iter_labeled(path) if e.get("label") == "benign"]


def benign_from_benchmark() -> list[str]:
    """Pull benign commands out of rtt.cli.benchmark.BENIGN_SCENARIOS.

    Imported lazily so a future refactor that moves BENIGN_SCENARIOS doesn't
    break collection.
    """
    from rtt.cli.benchmark import BENIGN_SCENARIOS

    out: list[str] = []
    for scenario in BENIGN_SCENARIOS:
        for cmd, _expected_alert in scenario["commands"]:
            out.append(cmd)
    return out
