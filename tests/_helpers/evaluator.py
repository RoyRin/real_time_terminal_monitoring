"""Robust assertion helpers for evaluator-layer tests.

Per `tests/CLAUDE.md`, the canonical assertion idiom is:

    filter alerts by rule_id == expected_id AND command CONTAINS test_tag

Counting alert-log lines is fragile because:
  - Sigma + native rules can both fire on the same command.
  - The alert log is shared across tests in non-hermetic mode.
  - A future refactor that dedupes sigma vs native would silently flip a
    line-count assertion.
"""

from __future__ import annotations

from typing import Iterable, Sequence


def find(
    alerts: Iterable[dict], *, rule_id: str, command_contains: str | None = None
) -> list[dict]:
    out = []
    for a in alerts:
        if a.get("rule_id") != rule_id:
            continue
        if command_contains is not None and command_contains not in a.get("command", ""):
            continue
        out.append(a)
    return out


def fired(alerts: Iterable[dict], rule_ids: Sequence[str]) -> set[str]:
    """Return the subset of rule_ids that appear in alerts."""
    seen = {a.get("rule_id") for a in alerts}
    return {r for r in rule_ids if r in seen}


def any_fired(alerts: Iterable[dict]) -> bool:
    return any(True for _ in alerts)
