#!/usr/bin/env python3
"""RTT Tier 2: Offline LLM-based session analysis and rule generation.

Reads command logs, groups by session, sends to Claude for analysis.
Outputs: suspicious activity reports and suggested detection rules.

Usage:
    rtt_analyze.py [--hours N] [--session-id ID] [--dry-run]

Options:
    --hours N        Analyze commands from the last N hours (default: 24)
    --session-id ID  Analyze only this session
    --dry-run        Print the prompt that would be sent, don't call the API
"""

import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone

import yaml

try:
    import anthropic
except ImportError:
    anthropic = None

RTT_DIR = os.path.expanduser("~/.rtt")
LOGS_DIR = os.path.join(RTT_DIR, "logs")
COMMANDS_LOG = os.path.join(LOGS_DIR, "commands.jsonl")
RULES_DIR = os.path.join(RTT_DIR, "rules")
LLM_RULES_DIR = os.path.join(RULES_DIR, "llm_generated")
REPORTS_DIR = os.path.join(RTT_DIR, "reports")

ANALYSIS_PROMPT = """\
You are a security analyst reviewing terminal command logs from a developer workstation.
Your job is to identify suspicious activity and generate detection rules.

## Command Logs (grouped by session)

{sessions}

## Instructions

1. **Threat Analysis**: Review each session for suspicious patterns. Consider:
   - Data exfiltration attempts (sending files to external services)
   - Credential theft or harvesting
   - Reconnaissance and enumeration
   - Persistence mechanisms (crontabs, startup scripts)
   - Defense evasion (clearing history, tampering with logs)
   - Lateral movement preparation
   - Commands that are benign alone but suspicious in sequence

2. **Rule Generation**: For any suspicious patterns you identify that are NOT already
   covered by existing rules, suggest new detection rules in this exact YAML format:

```yaml
- id: <short_snake_case_id>
  description: "<what this detects>"
  pattern: "<python regex pattern>"
  severity: <low|medium|high|critical>
  tags: [<relevant_tags>]
```

For sequence-based detections:
```yaml
- id: <short_snake_case_id>
  description: "<what this detects>"
  type: sequence
  sequence_patterns:
    - "<regex for first command>"
    - "<regex for second command>"
  window: <number of recent commands to check>
  severity: <low|medium|high|critical>
  tags: [<relevant_tags>]
```

## Existing Rules (do not duplicate these)

{existing_rules}

## Output Format

Respond with two sections:

### ANALYSIS
A brief narrative of findings per session. Flag anything suspicious with severity.

### NEW_RULES
The YAML block of suggested new rules (or "None" if no new rules needed).
"""


def load_commands(hours=24, session_id=None):
    """Load commands from the log file, filtered by time and optionally session."""
    if not os.path.exists(COMMANDS_LOG):
        print(f"No command log found at {COMMANDS_LOG}", file=sys.stderr)
        return {}

    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    sessions = {}

    with open(COMMANDS_LOG) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue

            # Parse timestamp
            ts_str = entry.get("ts", "")
            try:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            except ValueError:
                continue

            if ts < cutoff:
                continue

            sid = entry.get("session_id", "unknown")
            if session_id and sid != session_id:
                continue

            if sid not in sessions:
                sessions[sid] = {
                    "user": entry.get("user", "unknown"),
                    "tty": entry.get("tty", "unknown"),
                    "commands": [],
                }
            sessions[sid]["commands"].append({
                "ts": ts_str,
                "cwd": entry.get("cwd", ""),
                "cmd": entry.get("cmd", ""),
            })

    return sessions


def load_existing_rules():
    """Load existing rules for context (so LLM doesn't duplicate them)."""
    rules = []
    if not os.path.exists(RULES_DIR):
        return "None"
    for path in _find_yaml_files(RULES_DIR):
        try:
            with open(path) as f:
                data = yaml.safe_load(f)
                if isinstance(data, list):
                    rules.extend(data)
        except Exception:
            continue
    if not rules:
        return "None"
    return yaml.dump(rules, default_flow_style=False)


def _find_yaml_files(directory):
    """Recursively find YAML files."""
    import glob
    return glob.glob(os.path.join(directory, "**", "*.yaml"), recursive=True)


def format_sessions(sessions):
    """Format session data for the LLM prompt."""
    parts = []
    for sid, data in sessions.items():
        lines = [f"### Session {sid} (user: {data['user']}, tty: {data['tty']})"]
        for cmd in data["commands"]:
            lines.append(f"  [{cmd['ts']}] ({cmd['cwd']}) $ {cmd['cmd']}")
        parts.append("\n".join(lines))
    return "\n\n".join(parts)


def build_prompt(sessions, existing_rules):
    """Build the analysis prompt."""
    return ANALYSIS_PROMPT.format(
        sessions=format_sessions(sessions),
        existing_rules=existing_rules,
    )


def extract_rules_from_response(response_text):
    """Extract YAML rules from the LLM response."""
    # Find content between ```yaml and ``` after NEW_RULES
    in_rules_section = False
    in_yaml_block = False
    yaml_lines = []

    for line in response_text.split("\n"):
        if "NEW_RULES" in line:
            in_rules_section = True
            continue
        if in_rules_section:
            if line.strip().startswith("```yaml"):
                in_yaml_block = True
                continue
            if in_yaml_block and line.strip() == "```":
                break
            if in_yaml_block:
                yaml_lines.append(line)

    if not yaml_lines:
        return None

    yaml_text = "\n".join(yaml_lines)
    if yaml_text.strip().lower() == "none":
        return None

    try:
        return yaml.safe_load(yaml_text)
    except yaml.YAMLError:
        return None


def save_rules(rules):
    """Save LLM-generated rules to the llm_generated directory."""
    os.makedirs(LLM_RULES_DIR, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(LLM_RULES_DIR, f"llm_rules_{timestamp}.yaml")
    with open(path, "w") as f:
        yaml.dump(rules, f, default_flow_style=False)
    return path


def save_report(analysis_text, sessions_analyzed):
    """Save the analysis report."""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(REPORTS_DIR, f"analysis_{timestamp}.md")
    with open(path, "w") as f:
        f.write(f"# RTT Analysis Report — {timestamp}\n\n")
        f.write(f"Sessions analyzed: {sessions_analyzed}\n\n")
        f.write(analysis_text)
    return path


def main():
    parser = argparse.ArgumentParser(description="RTT Tier 2: Offline LLM analysis")
    parser.add_argument("--hours", type=int, default=24, help="Analyze last N hours")
    parser.add_argument("--session-id", help="Analyze only this session")
    parser.add_argument("--dry-run", action="store_true", help="Print prompt, don't call API")
    args = parser.parse_args()

    sessions = load_commands(hours=args.hours, session_id=args.session_id)
    if not sessions:
        print("No commands found for the specified time range.", file=sys.stderr)
        sys.exit(0)

    existing_rules = load_existing_rules()
    prompt = build_prompt(sessions, existing_rules)

    print(f"Loaded {sum(len(s['commands']) for s in sessions.values())} commands "
          f"across {len(sessions)} sessions", file=sys.stderr)

    if args.dry_run:
        print("\n--- PROMPT ---\n")
        print(prompt)
        return

    if anthropic is None:
        print("Error: 'anthropic' package not installed. Run: pip install anthropic", file=sys.stderr)
        sys.exit(2)

    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        print("Error: ANTHROPIC_API_KEY environment variable not set", file=sys.stderr)
        sys.exit(2)

    client = anthropic.Anthropic(api_key=api_key)
    print("Sending to Claude for analysis...", file=sys.stderr)

    message = client.messages.create(
        model="claude-sonnet-4-20250514",
        max_tokens=4096,
        messages=[{"role": "user", "content": prompt}],
    )

    response_text = message.content[0].text

    # Save report
    report_path = save_report(response_text, len(sessions))
    print(f"Report saved: {report_path}", file=sys.stderr)

    # Extract and save new rules
    new_rules = extract_rules_from_response(response_text)
    if new_rules:
        rules_path = save_rules(new_rules)
        print(f"New rules saved: {rules_path}", file=sys.stderr)
        print(f"  ({len(new_rules)} rules generated — review before enabling)")
    else:
        print("No new rules suggested.", file=sys.stderr)

    # Print the analysis to stdout
    print("\n" + response_text)


if __name__ == "__main__":
    main()
