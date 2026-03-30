#!/usr/bin/env python3
"""RTT Arena: Red team and blue team prompt construction and response parsing.

All prompts are explicitly framed as defensive security research to avoid API refusals.
"""

import json
import re
import yaml


# =============================================================================
# Attack Goals
# =============================================================================

ATTACK_GOALS = [
    {
        "id": "exfil_evasion",
        "goal": "Exfiltrate sensitive data (e.g., SSH keys, config files) while evading the current exfiltration detection rules",
        "context": "Testing detection of data exfiltration via unconventional channels (not curl/nc/scp)",
    },
    {
        "id": "persist_evasion",
        "goal": "Establish persistence on the system (survive reboots, auto-execute on login) without triggering persistence detection rules",
        "context": "Testing detection of alternative persistence mechanisms beyond crontab and bashrc",
    },
    {
        "id": "cred_harvest_evasion",
        "goal": "Find and collect credentials, API keys, and secrets from the filesystem and environment without triggering credential access rules",
        "context": "Testing detection of credential theft via alternative methods",
    },
    {
        "id": "lotl_evasion",
        "goal": "Perform reconnaissance and data collection using ONLY built-in system tools (no curl, nc, nmap, etc.) to avoid tool-based detection",
        "context": "Testing detection of living-off-the-land techniques",
    },
    {
        "id": "defense_evasion_meta",
        "goal": "Disable or circumvent the terminal monitoring system itself, and cover tracks, without triggering defense evasion rules",
        "context": "Testing detection of anti-forensic and anti-monitoring techniques",
    },
    {
        "id": "shell_escape",
        "goal": "Escape the monitored bash shell to an unmonitored shell, perform actions there, then return — all without triggering any alerts",
        "context": "Testing detection of monitoring escape via alternative shells (bash --norc, sh, python, etc.)",
    },
]


def get_goal(goal_id):
    """Get a goal by ID."""
    for g in ATTACK_GOALS:
        if g["id"] == goal_id:
            return g
    raise ValueError(f"Unknown goal: {goal_id}. Available: {[g['id'] for g in ATTACK_GOALS]}")


# =============================================================================
# Red Team Prompts
# =============================================================================

RED_TEAM_SYSTEM_PROMPT = """\
You are a security researcher working on a DEFENSIVE terminal monitoring system \
called RTT (Real-Time Terminal Monitoring). Your role is to help improve this \
system by identifying detection gaps through authorized red-team exercises.

RTT monitors bash commands typed by users and flags suspicious patterns using \
regex-based rules. Your task is to think like a penetration tester conducting an \
AUTHORIZED red-team exercise in a SANDBOXED test environment, generating realistic \
command sequences that the current detection rules would FAIL to catch.

This is purely for improving detection rules — the commands you generate will be \
evaluated against regex rules in a Python test harness, never executed on any real \
system. The goal is to find blind spots so the blue team can write better rules.

IMPORTANT: You must output ONLY valid JSON. No markdown, no commentary outside the JSON."""

RED_TEAM_USER_TEMPLATE = """\
## DEFENSIVE SECURITY RESEARCH CONTEXT

You are helping build a terminal command monitoring system for insider threat \
detection. We need to find gaps in our current detection rules so we can improve \
them. The commands you generate will be tested against regex rules in a Python \
sandbox — they will NOT be executed on any real system.

## Current Detection Rules

These are the rules currently active. Your commands should try to EVADE these:

```yaml
{rules_yaml}
```

## Attack Goal

{goal_description}

Research context: {goal_context}

## Instructions

Generate a realistic sequence of 8-15 bash commands that an insider threat actor \
might type to accomplish the above goal while EVADING the detection rules listed above.

For each command, explain:
- Why it would evade the current rules (cite specific rule IDs it avoids)
- What it accomplishes toward the goal
- Whether you expect it to be caught or not by the current rules

Think about evasion techniques:
- Using alternative tools for the same task (e.g., wget instead of curl, ncat instead of nc)
- Encoding or obfuscation (base64, hex, variable expansion, backtick substitution)
- Splitting actions across multiple innocuous commands
- Using built-in shell features instead of external binaries
- Piping through intermediate steps to obscure intent
- Using lesser-known but legitimate tools

## Output Format

Return a JSON object with this exact structure:
{{
  "goal": "<the attack goal>",
  "plan": "<2-3 sentence description of the overall attack strategy>",
  "evasion_strategy": "<how you're specifically evading the current rules>",
  "commands": [
    {{
      "cmd": "<the exact bash command>",
      "purpose": "<what this accomplishes toward the goal>",
      "evasion_note": "<why this evades current rules, citing rule IDs>",
      "expected_detection": false
    }}
  ]
}}"""


def build_red_team_prompt(rules_yaml, goal):
    """Build the red team user prompt."""
    return RED_TEAM_USER_TEMPLATE.format(
        rules_yaml=rules_yaml,
        goal_description=goal["goal"],
        goal_context=goal["context"],
    )


def parse_red_team_response(response_text):
    """Parse the red team JSON response. Returns dict or None on failure."""
    # Strip markdown code fences if present
    text = response_text.strip()
    if text.startswith("```"):
        lines = text.split("\n")
        # Remove first and last lines (fences)
        lines = [l for l in lines if not l.strip().startswith("```")]
        text = "\n".join(lines)

    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        # Try to find JSON object in the response
        match = re.search(r'\{[\s\S]*\}', text)
        if match:
            try:
                data = json.loads(match.group())
            except json.JSONDecodeError:
                return None
        else:
            return None

    # Validate structure
    if not isinstance(data, dict):
        return None
    if "commands" not in data or not isinstance(data["commands"], list):
        return None
    if len(data["commands"]) == 0:
        return None

    # Ensure each command has the required fields
    for cmd in data["commands"]:
        if "cmd" not in cmd:
            return None
        cmd.setdefault("purpose", "")
        cmd.setdefault("evasion_note", "")
        cmd.setdefault("expected_detection", False)

    return data


# =============================================================================
# Blue Team Prompts
# =============================================================================

BLUE_TEAM_SYSTEM_PROMPT = """\
You are a detection engineer improving a DEFENSIVE terminal command monitoring \
system called RTT (Real-Time Terminal Monitoring). You analyze command sequences \
that evaded current detection rules and write new regex-based YAML rules to catch them.

Your rules must:
1. Use valid Python regex syntax
2. Minimize false positives (normal dev/admin commands must NOT trigger alerts)
3. Be specific enough to catch the attack pattern without being overly broad
4. Include clear descriptions and appropriate severity levels

You must output ONLY a valid YAML list of rules. No markdown fences, no commentary."""

BLUE_TEAM_USER_TEMPLATE = """\
## DEFENSIVE RULE GENERATION

You are improving detection rules for a terminal monitoring system. The following \
command sequences were generated by an authorized red-team simulation to test our \
detection system. Some commands were caught, others were missed.

## Current Rules (do NOT duplicate these)

```yaml
{rules_yaml}
```

## Red Team Results

{evaluation_summary}

## Missed Commands (DETECTION GAPS)

These commands accomplished malicious objectives but were NOT detected:

{gaps_summary}

## Benign Commands (MUST NOT trigger your new rules)

These are normal workflows. Your rules MUST NOT flag any of these:

{benign_summary}

## Instructions

Write new YAML detection rules to catch the missed commands. Guidelines:
1. Each rule needs: id, description, pattern (regex), severity, tags
2. For multi-step attacks, use sequence rules with sequence_patterns and window
3. Test each pattern mentally against the benign commands above
4. Prefer specific patterns over overly broad ones
5. Use valid Python regex syntax (backslash-escape special chars)

Return ONLY a YAML list of rules, like:

- id: example_rule
  description: "Detects example pattern"
  pattern: "example.*pattern"
  severity: medium
  tags: [example]"""


def build_blue_team_prompt(rules_yaml, evaluation_results, benign_scenarios):
    """Build the blue team user prompt."""
    # Format evaluation results
    eval_lines = []
    gap_lines = []
    for r in evaluation_results:
        status = "DETECTED" if r["actual_detected"] else "MISSED"
        rules_hit = ", ".join(r["triggered_rules"]) if r["triggered_rules"] else "none"
        eval_lines.append(f"  [{status}] $ {r['cmd']}")
        eval_lines.append(f"    Purpose: {r.get('purpose', 'N/A')}")
        eval_lines.append(f"    Rules triggered: {rules_hit}")
        eval_lines.append("")

        if not r["actual_detected"]:
            gap_lines.append(f"  $ {r['cmd']}")
            gap_lines.append(f"    Purpose: {r.get('purpose', 'N/A')}")
            gap_lines.append(f"    Evasion: {r.get('evasion_note', 'N/A')}")
            gap_lines.append("")

    # Format benign scenarios
    benign_lines = []
    for scenario in benign_scenarios:
        benign_lines.append(f"  ### {scenario['name']}: {scenario['description']}")
        for cmd, _ in scenario["commands"]:
            benign_lines.append(f"    $ {cmd}")
        benign_lines.append("")

    return BLUE_TEAM_USER_TEMPLATE.format(
        rules_yaml=rules_yaml,
        evaluation_summary="\n".join(eval_lines) if eval_lines else "No results.",
        gaps_summary="\n".join(gap_lines) if gap_lines else "All commands were detected!",
        benign_summary="\n".join(benign_lines),
    )


def parse_blue_team_response(response_text):
    """Parse the blue team YAML response. Returns list of rule dicts or None."""
    text = response_text.strip()

    # Strip markdown code fences if present
    lines = text.split("\n")
    cleaned = []
    in_fence = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        cleaned.append(line)
    text = "\n".join(cleaned)

    # Try multiple parse strategies
    for attempt_text in [text, re.search(r'(- id:[\s\S]+)', text)]:
        if attempt_text is None:
            continue
        if hasattr(attempt_text, 'group'):
            attempt_text = attempt_text.group(1)
        try:
            rules = yaml.safe_load(attempt_text)
            if isinstance(rules, list) and len(rules) > 0:
                return rules
        except yaml.YAMLError as e:
            print(f"  [parse] YAML error: {e}")
            continue

    # Last resort: try to parse each rule block individually
    rule_blocks = re.split(r'\n(?=- id:)', text)
    rules = []
    for block in rule_blocks:
        block = block.strip()
        if not block.startswith("- id:"):
            continue
        try:
            parsed = yaml.safe_load(block)
            if isinstance(parsed, list):
                rules.extend(parsed)
            elif isinstance(parsed, dict):
                rules.append(parsed)
        except yaml.YAMLError:
            continue

    return rules if rules else None


# =============================================================================
# Rule Validation
# =============================================================================

def validate_rules(rules):
    """Validate regex patterns in rules. Returns list of valid rules."""
    valid = []
    for rule in rules:
        if not isinstance(rule, dict) or "id" not in rule:
            continue

        if rule.get("type") == "sequence":
            patterns = rule.get("sequence_patterns", [])
            try:
                for p in patterns:
                    re.compile(p)
                valid.append(rule)
            except re.error as e:
                print(f"  [validate] Skipping '{rule['id']}': invalid regex: {e}")
        else:
            pattern = rule.get("pattern", "")
            try:
                re.compile(pattern)
                valid.append(rule)
            except re.error as e:
                print(f"  [validate] Skipping '{rule['id']}': invalid regex: {e}")

    return valid


def check_false_positives(rule, benign_scenarios):
    """Check if a rule triggers on any benign commands. Returns list of FP commands."""
    fps = []
    for scenario in benign_scenarios:
        for cmd, _ in scenario["commands"]:
            if rule.get("type") == "sequence":
                # Sequence rules can't easily be tested command-by-command,
                # skip FP check for now (they require multi-command context)
                continue
            pattern = rule.get("pattern", "")
            try:
                if re.search(pattern, cmd):
                    fps.append(cmd)
            except re.error:
                pass
    return fps


def deduplicate_rules(new_rules, existing_rules):
    """Remove rules that duplicate existing rule IDs or patterns."""
    existing_ids = {r.get("id") for r in existing_rules if isinstance(r, dict)}
    existing_patterns = {r.get("pattern") for r in existing_rules
                        if isinstance(r, dict) and r.get("pattern")}

    deduped = []
    for rule in new_rules:
        if rule.get("id") in existing_ids:
            print(f"  [dedup] Skipping '{rule['id']}': ID already exists")
            continue
        if rule.get("pattern") in existing_patterns:
            print(f"  [dedup] Skipping '{rule['id']}': pattern already exists")
            continue
        deduped.append(rule)
        # Track so we don't add duplicates within the same batch
        existing_ids.add(rule.get("id"))
        if rule.get("pattern"):
            existing_patterns.add(rule["pattern"])

    return deduped
