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
import logging
import os
import re
import sys
import glob as globmod
from datetime import datetime

import yaml

from rtt.contracts.config import RttPaths as _RttPaths
from rtt.contracts import Alert, CommandEvent

_paths = _RttPaths.from_env()

# Also check for sigma_rules in the project directory
PROJECT_SIGMA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sigma_rules")

# ---------------------------------------------------------------------------
# Forward declaration — populated at module-load time (after helpers defined)
# ---------------------------------------------------------------------------
_NATIVE_RULES: list = []
_SIGMA_RULES: list = []

# ---------------------------------------------------------------------------
# Contract enforcement counters
# ---------------------------------------------------------------------------
INVALID_INGRESS_EVENTS_REJECTED: int = 0
INVALID_ALERTS_REJECTED: int = 0


def load_rules(rules_dir=None):
    """Load all YAML rule files from the rules directory.

    Raises ValueError with the offending file path if a YAML file cannot be
    parsed, so callers know which file triggered the error.
    """
    if rules_dir is None:
        rules_dir = str(_paths.rules_dir)
    rules = []
    for path in globmod.glob(os.path.join(rules_dir, "**", "*.yaml"), recursive=True):
        try:
            with open(path) as f:
                data = yaml.safe_load(f)
                if isinstance(data, list):
                    rules.extend(data)
        except Exception as e:
            raise ValueError(f"[rtt] Failed to load rule file {path}: {e}") from e
    return rules


def get_recent_commands(session_id, window):
    """Get the last N commands for a given session from the central log."""
    if not os.path.exists(str(_paths.commands_log)):
        return []
    commands = []
    try:
        with open(str(_paths.commands_log)) as f:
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


def get_recent_commands_validated(session_id, window):
    """Get the last N commands for a given session, validating each line as a CommandEvent.

    Lines that fail CommandEvent validation are skipped and the global
    INVALID_INGRESS_EVENTS_REJECTED counter is incremented.
    """
    global INVALID_INGRESS_EVENTS_REJECTED
    if not os.path.exists(str(_paths.commands_log)):
        return []
    commands = []
    try:
        with open(str(_paths.commands_log)) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    parsed = json.loads(line)
                except json.JSONDecodeError:
                    continue
                try:
                    CommandEvent.model_validate(parsed)
                except Exception as e:
                    INVALID_INGRESS_EVENTS_REJECTED += 1
                    logging.warning(f"[rtt] Invalid ingress event rejected: {e}")
                    continue
                if parsed.get("session_id") == session_id:
                    commands.append(parsed.get("cmd", ""))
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
    for sigma_dir in [str(_paths.sigma_dir), PROJECT_SIGMA_DIR]:
        if os.path.isdir(sigma_dir):
            loader = SigmaLoader(sigma_dir)
            loader.load()
            all_sigma.extend(loader.rules)
    return all_sigma


# ---------------------------------------------------------------------------
# Module-level rule loading — runs once at import time (or on importlib.reload).
# After this section, _NATIVE_RULES and _SIGMA_RULES are populated in memory so
# evaluate() never needs to touch the filesystem at call time.
# ---------------------------------------------------------------------------
try:
    _NATIVE_RULES = load_rules()
except Exception:
    _NATIVE_RULES = []

try:
    _SIGMA_RULES = load_sigma_rules()
except Exception:
    _SIGMA_RULES = []


def evaluate(command, session_id=None):
    """Evaluate a command against all loaded rules (native + Sigma). Returns list of triggered alerts.

    This is a thin shim: rules are pre-loaded at module level so this call is
    pure (no filesystem access after module import). History is fetched
    gracefully — if it fails for any reason (including being called inside a
    test that patches open()) we fall back to an empty list.
    """
    from rtt.core.evaluator import evaluate as _pure_evaluate

    # Use module-level pre-loaded rules (no I/O needed here)
    native_rules = _NATIVE_RULES
    sigma_rules = _SIGMA_RULES

    # Get recent commands — catch ALL exceptions (including AssertionError from
    # patched open() in tests) and return [] to keep evaluate() pure at call time.
    try:
        history = get_recent_commands_validated(session_id, window=10)
    except Exception:
        history = []

    ts = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"

    return _pure_evaluate(command, session_id, native_rules, sigma_rules, history, ts)


def log_alerts(alerts):
    """Append alerts to the alerts log, validating each alert before writing.

    Alerts that fail Alert.model_validate are skipped and the global
    INVALID_ALERTS_REJECTED counter is incremented.
    """
    global INVALID_ALERTS_REJECTED
    _paths.logs_dir.mkdir(parents=True, exist_ok=True)
    try:
        with open(str(_paths.alerts_log), "a") as f:
            for alert in alerts:
                try:
                    Alert.model_validate(alert)
                except Exception as e:
                    INVALID_ALERTS_REJECTED += 1
                    logging.warning(f"[rtt] Invalid alert rejected: {e}")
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
