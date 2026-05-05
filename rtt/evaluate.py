#!/usr/bin/env python3
"""RTT Tier 1: Rule-based command evaluation engine.

Loads YAML rules from ~/.rtt/rules/ and evaluates a single command against them.
Supports single-pattern regex matching and sequence detection across recent commands.

Usage:
    rtt_evaluate.py <command> [--session-id <id>]

Exit codes:
    0 - no alerts
    1 - alert(s) triggered (alerts printed as JSON to stdout)
    2 - error
"""

import json
import os
import re
import sys
import glob as globmod
from datetime import datetime

import yaml

RTT_DIR = os.path.expanduser("~/.rtt")
RULES_DIR = os.path.join(RTT_DIR, "rules")
SIGMA_DIR = os.path.join(RTT_DIR, "sigma_rules")
LOGS_DIR = os.path.join(RTT_DIR, "logs")
COMMANDS_LOG = os.path.join(LOGS_DIR, "commands.jsonl")
ALERTS_LOG = os.path.join(LOGS_DIR, "alerts.jsonl")

# Also check for sigma_rules in the project directory
PROJECT_SIGMA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sigma_rules")


def load_rules():
    """Load all YAML rule files from the rules directory."""
    rules = []
    for path in globmod.glob(os.path.join(RULES_DIR, "**", "*.yaml"), recursive=True):
        try:
            with open(path) as f:
                data = yaml.safe_load(f)
                if isinstance(data, list):
                    rules.extend(data)
        except Exception as e:
            print(f"[rtt] warning: failed to load {path}: {e}", file=sys.stderr)
    return rules


def get_recent_commands(session_id, window):
    """Get the last N commands for a given session from the central log."""
    if not os.path.exists(COMMANDS_LOG):
        return []
    commands = []
    try:
        with open(COMMANDS_LOG) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    if entry.get("session_id") == session_id:
                        commands.append(entry.get("cmd", ""))
                except json.JSONDecodeError:
                    continue
    except IOError:
        return []
    return commands[-window:]


def evaluate_single_rule(rule, command):
    """Evaluate a single regex-pattern rule against a command."""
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


def evaluate_sequence_rule(rule, command, session_id):
    """Evaluate a sequence rule: check if recent commands match the pattern sequence."""
    patterns = rule.get("sequence_patterns", [])
    window = rule.get("window", 10)
    if not patterns:
        return False

    recent = get_recent_commands(session_id, window)
    # Add current command to the sequence
    recent.append(command)

    # Check if all patterns appear in order in the recent history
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


def load_sigma_rules():
    """Load Sigma rules if available."""
    try:
        from rtt.sigma import SigmaLoader
    except ImportError:
        try:
            # Fallback for running as standalone script (e.g., in Docker container)
            from sigma import SigmaLoader
        except ImportError:
            return []

    all_sigma = []
    for sigma_dir in [SIGMA_DIR, PROJECT_SIGMA_DIR]:
        if os.path.isdir(sigma_dir):
            loader = SigmaLoader(sigma_dir)
            loader.load()
            all_sigma.extend(loader.rules)
    return all_sigma


def evaluate(command, session_id=None):
    """Evaluate a command against all loaded rules (native + Sigma). Returns list of triggered alerts."""
    rules = load_rules()
    alerts = []

    # Native RTT rules
    for rule in rules:
        triggered = False
        rule_type = rule.get("type", "single")

        if rule_type == "sequence" and session_id:
            triggered = evaluate_sequence_rule(rule, command, session_id)
        elif rule_type != "sequence":
            triggered = evaluate_single_rule(rule, command)

        if triggered:
            alert = {
                "ts": datetime.utcnow().isoformat() + "Z",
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

    # Sigma rules
    sigma_rules = load_sigma_rules()
    if sigma_rules:
        try:
            try:
                from rtt.sigma import evaluate_sigma_rules
            except ImportError:
                from sigma import evaluate_sigma_rules
            sigma_alerts = evaluate_sigma_rules(sigma_rules, command, session_id)
            # Dedup: skip sigma alerts whose title matches an already-seen description
            seen_ids = set()
            for a in sigma_alerts:
                if a["rule_id"] not in seen_ids:
                    seen_ids.add(a["rule_id"])
                    alerts.append(a)
        except ImportError:
            pass

    return alerts


# Counter for invalid alerts rejected at the contract boundary. Process-local;
# the future rtt-sink will export this as a metric.
INVALID_ALERTS_REJECTED = 0


def log_alerts(alerts):
    """Append alerts to the alerts log.

    Each alert is validated against ``rtt.contracts.Alert`` before write.
    Records that fail validation are logged to stderr and skipped (we do
    NOT crash the producer — that would lose every other alert in the
    batch). The reject counter ``INVALID_ALERTS_REJECTED`` is incremented
    so a future test/metric can detect contract drift in production.
    """
    global INVALID_ALERTS_REJECTED
    from pydantic import ValidationError
    from rtt.contracts import Alert

    os.makedirs(LOGS_DIR, exist_ok=True)
    try:
        with open(ALERTS_LOG, "a") as f:
            for alert in alerts:
                try:
                    Alert.model_validate(alert)
                except ValidationError as ve:
                    INVALID_ALERTS_REJECTED += 1
                    print(
                        f"[rtt] contract violation: alert rejected "
                        f"(rule_id={alert.get('rule_id')!r}): {ve.errors()[:1]}",
                        file=sys.stderr,
                    )
                    continue
                f.write(json.dumps(alert) + "\n")
    except IOError as e:
        print(f"[rtt] warning: failed to write alerts: {e}", file=sys.stderr)


def format_alert(alert):
    """Format an alert for terminal display."""
    severity = alert["severity"].upper()
    colors = {"LOW": "\033[33m", "MEDIUM": "\033[93m", "HIGH": "\033[91m", "CRITICAL": "\033[1;91m"}
    reset = "\033[0m"
    color = colors.get(severity, "\033[91m")
    return f"{color}[RTT ALERT - {severity}]{reset} {alert['description']} (rule: {alert['rule_id']})"


def main():
    if len(sys.argv) < 2:
        print("Usage: rtt_evaluate.py <command> [--session-id <id>]", file=sys.stderr)
        sys.exit(2)

    command = sys.argv[1]
    session_id = None

    if "--session-id" in sys.argv:
        idx = sys.argv.index("--session-id")
        if idx + 1 < len(sys.argv):
            session_id = sys.argv[idx + 1]

    alerts = evaluate(command, session_id)

    if alerts:
        log_alerts(alerts)
        # Silent — alerts go to log file only, web dashboard picks them up
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()
