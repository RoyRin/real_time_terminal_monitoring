#!/usr/bin/env python3
"""RTT: User behavior analysis combining command logs, file diffs, and alerts.

Produces a narrative summary, suspiciousness score (0-100), and a list of
related threats to investigate.

Usage:
    rtt_behavior.py [--session-id ID] [--hours N] [--json] [--dry-run] [--model MODEL]
"""

import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from utils.llm_api import anthropic_completion

RTT_DIR = os.path.expanduser("~/.rtt")
LOGS_DIR = os.path.join(RTT_DIR, "logs")
COMMANDS_LOG = os.path.join(LOGS_DIR, "commands.jsonl")
DIFFS_LOG = os.path.join(LOGS_DIR, "diffs.jsonl")
ALERTS_LOG = os.path.join(LOGS_DIR, "alerts.jsonl")
REPORTS_DIR = os.path.join(RTT_DIR, "reports")
DEFAULT_MODEL = "claude-sonnet-4-5-20250929"

SYSTEM_PROMPT = """\
You are a security analyst producing a behavioral profile of a terminal user \
session for a DEFENSIVE monitoring system. You have three data sources:
1. Command logs — every command the user typed
2. File change diffs — what files were edited and how
3. Security alerts — rules that fired during the session

Your analysis must be structured as JSON with these fields:

- "summary": A 2-4 sentence narrative of what the user was doing.
- "suspiciousness_score": An integer 0-100.
  0-20 = normal development/admin activity
  21-40 = slightly unusual but likely benign
  41-60 = concerning patterns worth investigating
  61-80 = multiple suspicious indicators
  81-100 = clearly malicious behavior pattern
- "score_reasoning": One sentence explaining the score.
- "connections": A list of 0-5 related threats or things a monitoring team \
should investigate further. Each has "description" and "relevance" (low/medium/high).

Be calibrated: normal git/docker/python workflows should score 0-10. \
Only raise the score when you see actual threat indicators."""

USER_TEMPLATE = """\
## Command Log ({n_commands} commands{session_label})

{commands}

## File Changes ({n_diffs} edits)

{diffs}

## Security Alerts ({n_alerts} fired)

{alerts}

Produce the behavioral analysis as JSON."""


def _load_jsonl(path, hours=None, session_id=None):
    """Load entries from a JSONL file, optionally filtered."""
    if not os.path.exists(path):
        return []
    cutoff = None
    if hours:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)

    entries = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue

            if cutoff:
                ts_str = entry.get("ts", "")
                try:
                    ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                    if ts < cutoff:
                        continue
                except ValueError:
                    continue

            if session_id and entry.get("session_id") != session_id:
                continue

            entries.append(entry)
    return entries


def _format_commands(commands, max_entries=500):
    """Format command entries for the prompt."""
    if not commands:
        return "No commands recorded."
    if len(commands) > max_entries:
        commands = commands[-max_entries:]
    lines = []
    for c in commands:
        lines.append(f"  [{c.get('ts', '?')}] ({c.get('cwd', '?')}) $ {c.get('cmd', '?')}")
    return "\n".join(lines)


def _format_diffs(diffs, max_entries=20):
    """Format diff entries for the prompt."""
    if not diffs:
        return "No file changes recorded."
    if len(diffs) > max_entries:
        diffs = diffs[-max_entries:]
    parts = []
    for d in diffs:
        summary = d.get("diff_summary")
        if summary:
            detail = f"Summary: {summary}"
        else:
            diff_text = d.get("diff_text", "")
            if len(diff_text) > 500:
                diff_text = diff_text[:500] + "... [truncated]"
            detail = f"Diff:\n{diff_text}"

        parts.append(
            f"  [{d.get('ts', '?')}] {d.get('cmd', '?')} -> {d.get('file_path', '?')}\n"
            f"    +{d.get('diff_lines_added', 0)} -{d.get('diff_lines_removed', 0)} lines\n"
            f"    {detail}"
        )
    return "\n".join(parts)


def _format_alerts(alerts):
    """Format alert entries for the prompt."""
    if not alerts:
        return "No alerts fired."
    lines = []
    for a in alerts:
        lines.append(
            f"  [{a.get('ts', '?')}] [{a.get('severity', '?').upper()}] "
            f"{a.get('rule_id', '?')}: {a.get('description', '?')}\n"
            f"    Command: {a.get('command', '?')}"
        )
    return "\n".join(lines)


def run_behavior_analysis(session_id=None, hours=24, model=DEFAULT_MODEL, dry_run=False):
    """Run behavior analysis. Returns dict with summary, score, connections.

    Can be imported and called from other modules (e.g., web API).
    """
    commands = _load_jsonl(COMMANDS_LOG, hours=hours, session_id=session_id)
    diffs = _load_jsonl(DIFFS_LOG, hours=hours, session_id=session_id)
    alerts = _load_jsonl(ALERTS_LOG, hours=hours, session_id=session_id)

    if not commands and not diffs and not alerts:
        return {"error": "No data found for the specified filters."}

    session_label = f", session {session_id}" if session_id else f", last {hours}h"

    prompt = USER_TEMPLATE.format(
        n_commands=len(commands),
        session_label=session_label,
        commands=_format_commands(commands),
        n_diffs=len(diffs),
        diffs=_format_diffs(diffs),
        n_alerts=len(alerts),
        alerts=_format_alerts(alerts),
    )

    if dry_run:
        return {"prompt": prompt, "system": SYSTEM_PROMPT}

    response = anthropic_completion(
        prompt=prompt,
        model=model,
        max_tokens=2048,
        temperature=0.3,
        system=SYSTEM_PROMPT,
        prefill="{",
    )

    # Response starts with { due to prefill
    try:
        result = json.loads(response)
    except json.JSONDecodeError:
        # Try to extract JSON
        import re
        match = re.search(r'\{[\s\S]*\}', response)
        if match:
            try:
                result = json.loads(match.group())
            except json.JSONDecodeError:
                return {"error": "Failed to parse LLM response", "raw": response}
        else:
            return {"error": "Failed to parse LLM response", "raw": response}

    # Add metadata
    result["metadata"] = {
        "session_id": session_id,
        "hours": hours,
        "model": model,
        "commands_analyzed": len(commands),
        "diffs_analyzed": len(diffs),
        "alerts_analyzed": len(alerts),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    return result


def main():
    parser = argparse.ArgumentParser(description="RTT: User behavior analysis")
    parser.add_argument("--session-id", help="Analyze specific session")
    parser.add_argument("--hours", type=int, default=24, help="Analyze last N hours (default: 24)")
    parser.add_argument("--model", default=DEFAULT_MODEL, help=f"Model (default: {DEFAULT_MODEL})")
    parser.add_argument("--json", action="store_true", help="Output structured JSON only")
    parser.add_argument("--dry-run", action="store_true", help="Print prompt without calling API")
    args = parser.parse_args()

    result = run_behavior_analysis(
        session_id=args.session_id,
        hours=args.hours,
        model=args.model,
        dry_run=args.dry_run,
    )

    if args.dry_run:
        print("\n=== SYSTEM PROMPT ===")
        print(result["system"])
        print(f"\n=== USER PROMPT ({len(result['prompt'])} chars) ===")
        print(result["prompt"])
        return

    if "error" in result:
        print(f"Error: {result['error']}", file=sys.stderr)
        if "raw" in result:
            print(result["raw"], file=sys.stderr)
        sys.exit(1)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        score = result.get("suspiciousness_score", 0)
        # Color the score
        if score <= 20:
            color = "\033[32m"  # green
        elif score <= 40:
            color = "\033[33m"  # yellow
        elif score <= 60:
            color = "\033[38;5;208m"  # orange
        else:
            color = "\033[31m"  # red
        reset = "\033[0m"

        print(f"\n{'=' * 60}")
        print(f"RTT Behavior Analysis")
        print(f"{'=' * 60}")
        meta = result.get("metadata", {})
        print(f"  Session: {meta.get('session_id', 'all')}")
        print(f"  Commands: {meta.get('commands_analyzed', 0)}, "
              f"Diffs: {meta.get('diffs_analyzed', 0)}, "
              f"Alerts: {meta.get('alerts_analyzed', 0)}")
        print(f"\n  Suspiciousness: {color}{score}/100{reset}")
        print(f"  Reasoning: {result.get('score_reasoning', 'N/A')}")
        print(f"\n  Summary: {result.get('summary', 'N/A')}")

        connections = result.get("connections", [])
        if connections:
            print(f"\n  Connections to investigate:")
            for c in connections:
                rel = c.get("relevance", "low")
                print(f"    [{rel.upper()}] {c.get('description', '?')}")

        print(f"\n{'=' * 60}")

    # Save report
    os.makedirs(REPORTS_DIR, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    sid = args.session_id or "all"
    report_path = os.path.join(REPORTS_DIR, f"behavior_{sid}_{ts}.json")
    with open(report_path, "w") as f:
        json.dump(result, f, indent=2)
    print(f"\nReport saved: {report_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
