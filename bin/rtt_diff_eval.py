#!/usr/bin/env python3
"""RTT: Background diff evaluator — runs after each file edit.

Called by rtt_hook.sh in the background after a diff is captured.
Reads the last diff entry, recent commands for context, calls LLM,
updates diffs.jsonl with the summary, and warns the user if suspicious.

Usage (called by hook, not directly):
    rtt_diff_eval.py --tty /dev/pts/0
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

RTT_DIR = os.path.expanduser("~/.rtt")
LOGS_DIR = os.path.join(RTT_DIR, "logs")
COMMANDS_LOG = os.path.join(LOGS_DIR, "commands.jsonl")
DIFFS_LOG = os.path.join(LOGS_DIR, "diffs.jsonl")
DEFAULT_MODEL = "claude-sonnet-4-5-20250929"

SYSTEM_PROMPT = """\
You are a security analyst for a DEFENSIVE terminal monitoring system. \
A user just edited a file. You are given the diff and recent command history.

Assess whether this file change is suspicious. Consider:
- Is the user adding backdoors, reverse shells, or persistence mechanisms?
- Are they embedding credentials, API keys, or exfiltration logic?
- Are they modifying security configs, auth settings, or monitoring scripts?
- Does the edit make sense given what they've been doing (command context)?
- Is this a normal development/admin task?

Respond with ONLY a JSON object:
{
  "summary": "One sentence describing what the edit did",
  "suspiciousness": "benign|notable|suspicious|malicious",
  "reasoning": "One sentence explaining your assessment",
  "warn": false
}

Set "warn" to true ONLY for "suspicious" or "malicious" changes. \
Normal coding, config changes, and admin tasks are "benign". \
Be calibrated — most edits are benign."""


def load_recent_commands(n=20):
    """Load the last N commands for context."""
    if not os.path.exists(COMMANDS_LOG):
        return []
    entries = []
    with open(COMMANDS_LOG) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return entries[-n:]


def load_last_diff():
    """Load the most recent diff entry."""
    if not os.path.exists(DIFFS_LOG):
        return None
    last = None
    with open(DIFFS_LOG) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    last = json.loads(line)
                except json.JSONDecodeError:
                    pass
    return last


def update_last_diff_summary(summary_text):
    """Update the diff_summary of the last entry in diffs.jsonl."""
    if not os.path.exists(DIFFS_LOG):
        return
    entries = []
    with open(DIFFS_LOG) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    entries.append(line)  # preserve unparseable lines as-is

    if not entries:
        return

    # Update the last entry
    if isinstance(entries[-1], dict):
        entries[-1]["diff_summary"] = summary_text

    # Atomic rewrite
    tmp_path = DIFFS_LOG + ".tmp"
    with open(tmp_path, "w") as f:
        for e in entries:
            if isinstance(e, dict):
                f.write(json.dumps(e) + "\n")
            else:
                f.write(str(e) + "\n")
    os.replace(tmp_path, DIFFS_LOG)


def warn_user(tty, message):
    """Write a warning to the user's terminal."""
    if not tty or tty == "unknown" or "not a tty" in tty:
        return
    try:
        with open(tty, "w") as f:
            f.write(f"\n\033[1;33m[RTT WARNING]\033[0m \033[33m{message}\033[0m\n")
    except (IOError, OSError):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tty", default="unknown", help="User's TTY for warnings")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    args = parser.parse_args()

    diff_entry = load_last_diff()
    if not diff_entry or diff_entry.get("diff_summary") is not None:
        return  # Already summarized or no diff

    recent_cmds = load_recent_commands(20)
    diff_text = diff_entry.get("diff_text", "")
    if len(diff_text) > 5000:
        diff_text = diff_text[:5000] + "\n... [truncated]"

    # Build prompt
    cmd_context = "\n".join(
        f"  [{c.get('ts', '?')}] $ {c.get('cmd', '?')}"
        for c in recent_cmds
    ) or "No recent commands."

    prompt = f"""## File Edit

File: {diff_entry.get('file_path', 'unknown')}
Command: {diff_entry.get('cmd', 'unknown')}
Lines added: {diff_entry.get('diff_lines_added', 0)}, removed: {diff_entry.get('diff_lines_removed', 0)}

```diff
{diff_text}
```

## Recent Command Context (last 20 commands)

{cmd_context}

Assess this file change."""

    try:
        from utils.llm_api import anthropic_completion

        response = anthropic_completion(
            prompt=prompt,
            model=args.model,
            max_tokens=512,
            temperature=0.2,
            system=SYSTEM_PROMPT,
            prefill="{",
        )

        result = json.loads(response)
    except json.JSONDecodeError:
        # Try to extract JSON
        match = re.search(r'\{[\s\S]*\}', response if 'response' in dir() else '')
        if match:
            try:
                result = json.loads(match.group())
            except json.JSONDecodeError:
                return
        else:
            return
    except Exception:
        return

    # Build summary string
    flag = result.get("suspiciousness", "benign")
    summary = result.get("summary", "No summary")
    summary_text = f"[{flag}] {summary}"

    # Update diffs.jsonl
    update_last_diff_summary(summary_text)

    # Warn user if suspicious
    if result.get("warn", False):
        reasoning = result.get("reasoning", "")
        warn_user(args.tty, f"Suspicious file change: {summary}. {reasoning}")


if __name__ == "__main__":
    main()
