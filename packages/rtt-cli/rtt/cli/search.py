#!/usr/bin/env python3
"""RTT Cross-Session Search: Query the central command log.

Usage:
    rtt_search.py <query> [options]

Examples:
    rtt_search.py "curl"                    # keyword search
    rtt_search.py -r "curl.*-d.*@"          # regex search
    rtt_search.py -s 12345                  # all commands from session 12345
    rtt_search.py --cwd /etc                # commands run from /etc
    rtt_search.py --since 2h                # commands from last 2 hours
    rtt_search.py --cross-session "passwd"  # correlate across sessions
    rtt_search.py --alerts                  # show triggered alerts
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

from rtt.contracts.config import RttPaths as _RttPaths
_paths = _RttPaths.from_env()
COMMANDS_LOG = str(_paths.commands_log)
ALERTS_LOG = str(_paths.alerts_log)

# Terminal colors
C_RESET = "\033[0m"
C_BOLD = "\033[1m"
C_DIM = "\033[2m"
C_GREEN = "\033[32m"
C_YELLOW = "\033[33m"
C_CYAN = "\033[36m"
C_RED = "\033[91m"


def parse_since(since_str):
    """Parse a relative time string like '2h', '30m', '7d' into a datetime."""
    unit = since_str[-1].lower()
    try:
        value = int(since_str[:-1])
    except ValueError:
        print(f"Invalid time format: {since_str}", file=sys.stderr)
        sys.exit(2)

    multipliers = {"m": 60, "h": 3600, "d": 86400}
    if unit not in multipliers:
        print(f"Unknown time unit '{unit}'. Use m (minutes), h (hours), d (days).", file=sys.stderr)
        sys.exit(2)

    seconds = value * multipliers[unit]
    return datetime.now(timezone.utc) - timedelta(seconds=seconds)


def load_log(path):
    """Load a JSONL log file, yielding parsed entries."""
    if not os.path.exists(path):
        return
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def parse_ts(ts_str):
    """Parse an ISO timestamp string."""
    try:
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def search_commands(query=None, regex=None, session_id=None, cwd=None, since=None, user=None):
    """Search the command log with various filters."""
    results = []
    cutoff = parse_since(since) if since else None

    for entry in load_log(COMMANDS_LOG):
        # Time filter
        if cutoff:
            ts = parse_ts(entry.get("ts", ""))
            if ts and ts < cutoff:
                continue

        # Session filter
        if session_id and entry.get("session_id") != session_id:
            continue

        # CWD filter
        if cwd and not entry.get("cwd", "").startswith(cwd):
            continue

        # User filter
        if user and entry.get("user") != user:
            continue

        cmd = entry.get("cmd", "")

        # Query filter
        if query and query.lower() not in cmd.lower():
            continue

        # Regex filter
        if regex:
            try:
                if not re.search(regex, cmd):
                    continue
            except re.error as e:
                print(f"Invalid regex: {e}", file=sys.stderr)
                sys.exit(2)

        results.append(entry)

    return results


def search_alerts(query=None, since=None):
    """Search the alerts log."""
    results = []
    cutoff = parse_since(since) if since else None

    for entry in load_log(ALERTS_LOG):
        if cutoff:
            ts = parse_ts(entry.get("ts", ""))
            if ts and ts < cutoff:
                continue
        if query:
            searchable = json.dumps(entry).lower()
            if query.lower() not in searchable:
                continue
        results.append(entry)

    return results


def cross_session_report(results):
    """Group results by session and show a cross-session view."""
    sessions = {}
    for entry in results:
        sid = entry.get("session_id", "unknown")
        if sid not in sessions:
            sessions[sid] = []
        sessions[sid].append(entry)

    print(f"\n{C_BOLD}Cross-Session Report: {len(sessions)} sessions, {len(results)} matching commands{C_RESET}\n")

    for sid, cmds in sorted(sessions.items()):
        print(f"{C_CYAN}Session {sid}{C_RESET} ({len(cmds)} matches):")
        for entry in cmds:
            ts = entry.get("ts", "")[:19]
            cwd = entry.get("cwd", "")
            cmd = entry.get("cmd", "")
            print(f"  {C_DIM}{ts}{C_RESET} {C_DIM}({cwd}){C_RESET} $ {cmd}")
        print()


def format_entry(entry):
    """Format a single log entry for display."""
    ts = entry.get("ts", "")[:19]
    sid = entry.get("session_id", "?")
    cwd = entry.get("cwd", "")
    cmd = entry.get("cmd", "")
    return f"{C_DIM}{ts}{C_RESET} {C_CYAN}[{sid}]{C_RESET} {C_DIM}({cwd}){C_RESET} $ {cmd}"


def format_alert(alert):
    """Format an alert entry for display."""
    ts = alert.get("ts", "")[:19]
    severity = alert.get("severity", "?").upper()
    rule_id = alert.get("rule_id", "?")
    desc = alert.get("description", "")
    cmd = alert.get("command", "")
    sid = alert.get("session_id", "?")
    sev_colors = {"LOW": C_YELLOW, "MEDIUM": C_YELLOW, "HIGH": C_RED, "CRITICAL": f"\033[1m{C_RED}"}
    color = sev_colors.get(severity, C_RED)
    return f"{C_DIM}{ts}{C_RESET} {color}[{severity}]{C_RESET} {rule_id}: {desc}\n  {C_CYAN}[{sid}]{C_RESET} $ {cmd}"


def main():
    parser = argparse.ArgumentParser(description="RTT Cross-Session Search")
    parser.add_argument("query", nargs="?", help="Keyword to search for")
    parser.add_argument("-r", "--regex", help="Regex pattern to match against commands")
    parser.add_argument("-s", "--session-id", help="Filter by session ID")
    parser.add_argument("--cwd", help="Filter by working directory prefix")
    parser.add_argument("--since", help="Time filter: e.g., 2h, 30m, 7d")
    parser.add_argument("--user", help="Filter by username")
    parser.add_argument("--cross-session", action="store_true",
                        help="Show cross-session correlation view")
    parser.add_argument("--alerts", action="store_true", help="Search alerts instead of commands")
    parser.add_argument("-n", "--limit", type=int, default=100, help="Max results (default: 100)")
    args = parser.parse_args()

    if args.alerts:
        results = search_alerts(query=args.query, since=args.since)
        if not results:
            print("No alerts found.", file=sys.stderr)
            sys.exit(0)
        print(f"\n{C_BOLD}{len(results)} alert(s) found:{C_RESET}\n")
        for alert in results[-args.limit:]:
            print(format_alert(alert))
            print()
        return

    results = search_commands(
        query=args.query,
        regex=args.regex,
        session_id=args.session_id,
        cwd=args.cwd,
        since=args.since,
        user=args.user,
    )

    if not results:
        print("No matching commands found.", file=sys.stderr)
        sys.exit(0)

    if args.cross_session:
        cross_session_report(results)
    else:
        total = len(results)
        displayed = results[-args.limit:]
        if total > args.limit:
            print(f"{C_DIM}(showing last {args.limit} of {total} results){C_RESET}\n")
        for entry in displayed:
            print(format_entry(entry))


if __name__ == "__main__":
    main()
