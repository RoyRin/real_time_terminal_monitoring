#!/usr/bin/env python3
"""RTT Sigma Rule Loader: Load and evaluate Sigma rules alongside native RTT rules.

Supports loading Sigma YAML rules (industry standard) and evaluating them
against terminal commands. Handles field mapping from raw command strings
to Sigma's field-based matching system.

Usage as library:
    from rtt_sigma import SigmaLoader, evaluate_sigma_rules
    loader = SigmaLoader("/path/to/sigma/rules")
    loader.load()
    alerts = evaluate_sigma_rules(loader.rules, "cat /etc/shadow")

Usage as CLI:
    rtt_sigma.py --rules-dir ./sigma_rules "cat /etc/shadow"
    rtt_sigma.py --rules-dir ./sigma_rules --list
"""

import argparse
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Dict, Any, Optional

import yaml


@dataclass
class SigmaRule:
    """A loaded Sigma rule."""
    title: str
    id: str
    description: str
    level: str  # informational, low, medium, high, critical
    tags: List[str] = field(default_factory=list)
    detection: Dict[str, Any] = field(default_factory=dict)
    logsource: Dict[str, str] = field(default_factory=dict)
    falsepositives: List[str] = field(default_factory=list)
    author: str = ""
    filepath: str = ""

    @property
    def mitre_tags(self) -> List[str]:
        return [t for t in self.tags if t.startswith("attack.")]

    @property
    def mitre_techniques(self) -> List[str]:
        return [t for t in self.tags if t.startswith("attack.t")]

    @property
    def severity(self) -> str:
        """Map Sigma level to our severity."""
        return {"informational": "low", "low": "low", "medium": "medium",
                "high": "high", "critical": "critical"}.get(self.level, "medium")


def extract_command_fields(command: str) -> Dict[str, str]:
    """Parse a command string into Sigma-compatible fields (a0, a1, a2, etc.)."""
    parts = command.split()
    if not parts:
        return {}

    fields = {
        "type": "EXECVE",
        "CommandLine": command,
        "a0": parts[0].split("/")[-1],  # command name without path
    }
    for i, arg in enumerate(parts[1:], start=1):
        fields[f"a{i}"] = arg

    # Full context for broad matching
    fields["_full_context"] = command
    return fields


def _check_field_match(field_spec: str, expected_values: Any, entry: Dict[str, str]) -> bool:
    """Check if a field matches expected values with Sigma modifiers."""
    if "|" in field_spec:
        field_name, modifier = field_spec.split("|", 1)
    else:
        field_name, modifier = field_spec, None

    field_value = entry.get(field_name, "")
    if not field_value:
        field_value = entry.get("_full_context", "")
    field_value = str(field_value).lower()

    if not isinstance(expected_values, list):
        expected_values = [expected_values]

    if modifier == "all":
        return all(str(v).lower() in field_value for v in expected_values)

    for expected in expected_values:
        expected = str(expected).lower()
        if modifier == "contains":
            if expected in field_value:
                return True
        elif modifier == "startswith":
            if field_value.startswith(expected):
                return True
        elif modifier == "endswith":
            if field_value.endswith(expected):
                return True
        elif modifier == "re":
            if re.search(expected, field_value, re.IGNORECASE):
                return True
        else:
            # Exact match
            if expected == field_value:
                return True

    return False


def _check_selection(selection: Dict, entry: Dict[str, str]) -> bool:
    """Check if all fields in a selection match."""
    if not selection:
        return False
    return all(_check_field_match(field_spec, values, entry)
               for field_spec, values in selection.items())


def _evaluate_condition(condition: str, selections: Dict, filters: Dict,
                        entry: Dict[str, str]) -> bool:
    """Evaluate a Sigma condition string."""
    if not condition:
        return False

    # Simple: "selection"
    if condition.strip() == "selection":
        return _check_selection(selections.get("selection", {}), entry)

    # "selection and not filter"
    if "and not" in condition:
        parts = condition.split("and not")
        sel_name = parts[0].strip()
        fil_name = parts[1].strip() if len(parts) > 1 else ""
        sel_match = _check_selection(selections.get(sel_name, {}), entry)
        fil_match = _check_selection(filters.get(fil_name, {}), entry) if fil_name else False
        return sel_match and not fil_match

    # "sel1 and sel2"
    if " and " in condition:
        parts = [p.strip() for p in condition.split(" and ")]
        results = []
        for part in parts:
            if part.startswith("not "):
                name = part[4:]
                results.append(not _check_selection(
                    filters.get(name, selections.get(name, {})), entry))
            else:
                results.append(_check_selection(selections.get(part, {}), entry))
        return all(results)

    # "sel1 or sel2"
    if " or " in condition:
        parts = [p.strip() for p in condition.split(" or ")]
        return any(_check_selection(selections.get(p, {}), entry) for p in parts)

    # Default: treat as selection name
    return _check_selection(selections.get(condition, {}), entry)


def evaluate_sigma_rule(rule: SigmaRule, command: str) -> bool:
    """Evaluate a single Sigma rule against a command string."""
    entry = extract_command_fields(command)
    detection = rule.detection
    if not detection:
        return False

    selections = {}
    filters = {}
    for key, value in detection.items():
        if key == "condition":
            continue
        elif key.startswith("filter"):
            filters[key] = value
        else:
            selections[key] = value

    condition = detection.get("condition", "")
    return _evaluate_condition(condition, selections, filters, entry)


def evaluate_sigma_rules(rules: List[SigmaRule], command: str,
                         session_id: str = None) -> List[Dict[str, Any]]:
    """Evaluate all Sigma rules against a command. Returns list of alert dicts."""
    from datetime import datetime
    alerts = []
    for rule in rules:
        if evaluate_sigma_rule(rule, command):
            alerts.append({
                "ts": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z",
                "rule_id": f"sigma_{rule.id[:8]}",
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


class SigmaLoader:
    """Loads Sigma rules from a directory."""

    def __init__(self, rules_dir: str):
        self.rules_dir = Path(rules_dir)
        self.rules: List[SigmaRule] = []

    def load(self) -> int:
        """Load all Sigma rules from the directory. Returns count loaded."""
        if not self.rules_dir.exists():
            return 0

        rule_files = list(self.rules_dir.rglob("*.yml")) + list(self.rules_dir.rglob("*.yaml"))
        loaded = 0

        for filepath in rule_files:
            try:
                with open(filepath) as f:
                    data = yaml.safe_load(f)
                if not data or not isinstance(data, dict):
                    continue
                if "detection" not in data:
                    continue

                rule = SigmaRule(
                    title=data.get("title", "Untitled"),
                    id=data.get("id", str(filepath)),
                    description=data.get("description", ""),
                    level=data.get("level", "medium"),
                    tags=data.get("tags", []),
                    detection=data.get("detection", {}),
                    logsource=data.get("logsource", {}),
                    falsepositives=data.get("falsepositives", []),
                    author=data.get("author", ""),
                    filepath=str(filepath),
                )
                self.rules.append(rule)
                loaded += 1
            except Exception as e:
                print(f"Warning: Failed to load {filepath}: {e}", file=sys.stderr)

        # Sort by rule id so alert order is deterministic across filesystems
        # (macOS vs Linux differ in os.scandir / rglob ordering).
        self.rules.sort(key=lambda r: r.id)
        return loaded

    def stats(self) -> Dict[str, Any]:
        levels = {}
        for r in self.rules:
            levels[r.level] = levels.get(r.level, 0) + 1
        return {"total": len(self.rules), "by_level": levels}


def main():
    parser = argparse.ArgumentParser(description="RTT Sigma Rule Loader")
    parser.add_argument("command", nargs="?", help="Command to evaluate")
    parser.add_argument("--rules-dir", default="sigma_rules",
                        help="Directory containing Sigma YAML rules")
    parser.add_argument("--list", action="store_true", help="List loaded rules")
    args = parser.parse_args()

    loader = SigmaLoader(args.rules_dir)
    count = loader.load()
    print(f"Loaded {count} Sigma rules from {args.rules_dir}", file=sys.stderr)

    if args.list:
        for r in loader.rules:
            mitre = ", ".join(r.mitre_techniques) or "none"
            print(f"  [{r.level.upper():12s}] {r.title:50s} MITRE: {mitre}")
        return

    if args.command:
        alerts = evaluate_sigma_rules(loader.rules, args.command)
        if alerts:
            for a in alerts:
                print(f"  ALERT [{a['severity'].upper()}] {a['description']}")
                if a['mitre']:
                    print(f"    MITRE: {', '.join(a['mitre'])}")
        else:
            print("  No alerts.")


if __name__ == "__main__":
    main()
