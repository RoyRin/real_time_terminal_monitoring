"""Pure evaluator core — no I/O, no environment reads, no time calls.

All inputs are passed explicitly as parameters. This function is suitable for
embedding in server contexts, hot paths, or hermetic test environments.
"""

from __future__ import annotations

import re
from typing import Any


def _evaluate_single_rule(rule: dict, command: str) -> bool:
    """Evaluate a single regex-pattern rule against a command. Pure."""
    pattern = rule.get("pattern", "")
    if not pattern:
        return False
    try:
        if not re.search(pattern, command):
            return False
        # Check exclude_patterns — if any match, it's a false positive override
        for exclude in rule.get("exclude_patterns", []):
            try:
                if re.search(exclude, command):
                    return False
            except re.error:
                pass
        return True
    except re.error:
        return False


def _evaluate_sequence_rule(rule: dict, command: str, history: list[str]) -> bool:
    """Evaluate a sequence rule against pre-fetched history. Pure."""
    patterns = rule.get("sequence_patterns", [])
    window = rule.get("window", 10)
    if not patterns:
        return False

    # Combine recent history (up to window) + current command
    recent = list(history[-window:]) + [command]

    # Check if all patterns appear in order
    pattern_idx = 0
    for cmd in recent:
        try:
            if re.search(patterns[pattern_idx], cmd):
                pattern_idx += 1
                if pattern_idx >= len(patterns):
                    return True
        except re.error:
            continue
    return False


def _evaluate_sigma_rules_pure(sigma_rules: list, command: str, session_id: str | None, ts: str) -> list[dict]:
    """Evaluate Sigma rules against a command without I/O. Pure."""
    from rtt.sigma import evaluate_sigma_rule

    alerts = []
    seen_ids: set[str] = set()
    for rule in sigma_rules:
        if evaluate_sigma_rule(rule, command):
            rule_id = f"sigma_{rule.id[:8]}"
            if rule_id not in seen_ids:
                seen_ids.add(rule_id)
                alerts.append({
                    "ts": ts,
                    "rule_id": rule_id,
                    "rule_source": "sigma",
                    "description": rule.title,
                    "severity": rule.severity,
                    "tags": rule.tags,
                    "mitre": rule.mitre_techniques,
                    "command": command,
                    "session_id": session_id,
                    "sigma_level": rule.level,
                    "falsepositives": rule.falsepositives,
                })
    return alerts


def evaluate(
    command: str,
    session_id: str | None,
    native_rules: list[dict],
    sigma_rules: list,
    history: list[str],
    ts: str,
) -> list[dict]:
    """Pure evaluation function. No I/O, no filesystem access, no time calls.

    Parameters
    ----------
    command:
        The command string to evaluate.
    session_id:
        The session identifier (used for sequence rules).
    native_rules:
        List of native rule dicts (loaded externally).
    sigma_rules:
        List of SigmaRule objects (loaded externally).
    history:
        Recent commands for this session (list of str), used by sequence rules.
    ts:
        Canonical timestamp string (YYYY-MM-DDTHH:MM:SS.ffffffZ) to stamp alerts.

    Returns
    -------
    list of alert dicts, one per triggered rule.
    """
    alerts: list[dict] = []

    # Native RTT rules
    for rule in native_rules:
        triggered = False
        rule_type = rule.get("type", "single")

        if rule_type == "sequence" and session_id:
            triggered = _evaluate_sequence_rule(rule, command, history)
        elif rule_type != "sequence":
            triggered = _evaluate_single_rule(rule, command)

        if triggered:
            alert = {
                "ts": ts,
                "rule_id": rule.get("id", "unknown"),
                "rule_source": "native",
                "description": rule.get("description", ""),
                "severity": rule.get("severity", "medium"),
                "tags": rule.get("tags", []),
                "mitre": rule.get("mitre", []),
                "command": command,
                "session_id": session_id,
            }
            alerts.append(alert)

    # Sigma rules (pure — we call evaluate_sigma_rule directly, no loading)
    if sigma_rules:
        sigma_alerts = _evaluate_sigma_rules_pure(sigma_rules, command, session_id, ts)
        alerts.extend(sigma_alerts)

    return alerts
