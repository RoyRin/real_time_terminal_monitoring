#!/usr/bin/env python3
"""RTT Tier 2: Offline LLM-based session analysis and rule generation.

Reads command logs, groups by session, sends to Claude for analysis.
Outputs: suspicious activity reports and suggested detection rules.

Usage:
    rtt_analyze.py [--hours N] [--session-id ID] [--dry-run] [--model MODEL]

Options:
    --hours N        Analyze commands from the last N hours (default: 24)
    --session-id ID  Analyze only this session
    --dry-run        Print the prompt that would be sent, don't call the API
    --model MODEL    Model to use (default: claude-sonnet-4-5-20250929)
"""

import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

# Add project root to path so we can import utils
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from utils.llm_api import anthropic_completion

RTT_DIR = os.path.expanduser("~/.rtt")
LOGS_DIR = os.path.join(RTT_DIR, "logs")
COMMANDS_LOG = os.path.join(LOGS_DIR, "commands.jsonl")
RULES_DIR = os.path.join(RTT_DIR, "rules")
LLM_RULES_DIR = os.path.join(RULES_DIR, "llm_generated")
REPORTS_DIR = os.path.join(RTT_DIR, "reports")

DEFAULT_MODEL = "claude-sonnet-4-5-20250929"

SYSTEM_PROMPT = """\
You are a security analyst reviewing terminal command logs from a developer workstation.
Your job is to:
1. Identify suspicious activity that existing rules miss
2. Generate new detection rules in YAML format
3. Be precise — minimize false positives while catching real threats

Focus on patterns that are hard to catch with simple regex:
- Commands that are benign alone but suspicious in sequence
- Subtle data exfiltration (e.g., encoding data in DNS queries, piping through base64)
- Living-off-the-land techniques using only standard tools
- Slow exfiltration spread across sessions
- Unusual combinations of recon + action"""

ANALYSIS_PROMPT = """\
## Command Logs (grouped by session)

{sessions}

## Existing Rules (do not duplicate these)

{existing_rules}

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
   covered by existing rules, suggest new detection rules.

   Single-pattern rule format:
   ```yaml
   - id: <short_snake_case_id>
     description: "<what this detects>"
     pattern: "<python regex pattern>"
     severity: <low|medium|high|critical>
     tags: [<relevant_tags>]
   ```

   Sequence rule format:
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

## Output Format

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
    import glob
    for path in glob.glob(os.path.join(RULES_DIR, "**", "*.yaml"), recursive=True):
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


def validate_rules(rules):
    """Validate that generated rules have correct format and working regex."""
    import re
    valid = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        if "id" not in rule:
            continue

        # Validate regex patterns
        if rule.get("type") == "sequence":
            patterns = rule.get("sequence_patterns", [])
            try:
                for p in patterns:
                    re.compile(p)
                valid.append(rule)
            except re.error as e:
                print(f"  Skipping rule '{rule['id']}': invalid regex: {e}", file=sys.stderr)
        else:
            pattern = rule.get("pattern", "")
            try:
                re.compile(pattern)
                valid.append(rule)
            except re.error as e:
                print(f"  Skipping rule '{rule['id']}': invalid regex: {e}", file=sys.stderr)

    return valid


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
    parser.add_argument("--model", default=DEFAULT_MODEL, help=f"Model to use (default: {DEFAULT_MODEL})")
    args = parser.parse_args()

    sessions = load_commands(hours=args.hours, session_id=args.session_id)
    if not sessions:
        print("No commands found for the specified time range.", file=sys.stderr)
        sys.exit(0)

    existing_rules = load_existing_rules()
    prompt = build_prompt(sessions, existing_rules)

    total_cmds = sum(len(s['commands']) for s in sessions.values())
    print(f"Loaded {total_cmds} commands across {len(sessions)} sessions", file=sys.stderr)

    if args.dry_run:
        print("\n--- SYSTEM PROMPT ---\n")
        print(SYSTEM_PROMPT)
        print("\n--- USER PROMPT ---\n")
        print(prompt)
        return

    print(f"Sending to {args.model} for analysis...", file=sys.stderr)

    response_text = anthropic_completion(
        prompt=prompt,
        model=args.model,
        max_tokens=4096,
        temperature=0.3,
        system=SYSTEM_PROMPT,
    )

    # Save report
    report_path = save_report(response_text, len(sessions))
    print(f"Report saved: {report_path}", file=sys.stderr)

    # Extract, validate, and save new rules
    new_rules = extract_rules_from_response(response_text)
    if new_rules:
        valid_rules = validate_rules(new_rules)
        if valid_rules:
            rules_path = save_rules(valid_rules)
            print(f"New rules saved: {rules_path}", file=sys.stderr)
            print(f"  {len(valid_rules)} valid rules generated "
                  f"(out of {len(new_rules)} suggested)", file=sys.stderr)
        else:
            print("No valid rules in suggestions.", file=sys.stderr)
    else:
        print("No new rules suggested.", file=sys.stderr)

    # Print the full analysis
    print("\n" + response_text)


if __name__ == "__main__":
    main()
