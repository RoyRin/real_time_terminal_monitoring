#!/usr/bin/env python3
"""RTT Full Pipeline: End-to-end red-team/blue-team with automated FP/FN refinement.

Runs the complete cycle:
  1. Red-team/blue-team arena for each goal (generates attacks + new rules)
  2. Full benchmark evaluation (FP + FN analysis)
  3. If FP or FN > 0: LLM-assisted rule refinement (up to N retries)
  4. If still imperfect after retries: generate human review report
  5. Repeat for all goals

Usage:
    rtt_full_pipeline.py [--goals all] [--refine-retries 3] [--model MODEL] [--dry-run]
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "bin"))

from utils.llm_api import anthropic_completion
from rtt_evaluate import evaluate, load_rules, evaluate_single_rule
from rtt_benchmark import SCENARIOS, BENIGN_SCENARIOS, run_scenario, BenchmarkResult
from rtt_arena_agents import (
    ATTACK_GOALS, get_goal,
    RED_TEAM_SYSTEM_PROMPT, build_red_team_prompt, parse_red_team_response,
    BLUE_TEAM_SYSTEM_PROMPT, build_blue_team_prompt, parse_blue_team_response,
    validate_rules, check_false_positives, deduplicate_rules,
)
from rtt_dataset import add_entry as dataset_add, load_dataset, evaluate_dataset

RTT_DIR = os.path.expanduser("~/.rtt")
ARENA_RULES_DIR = os.path.join(RTT_DIR, "rules", "arena_generated")
REPORTS_DIR = os.path.join(RTT_DIR, "reports")
DEFAULT_MODEL = "claude-sonnet-4-5-20250929"


# =============================================================================
# Phase 1: Red-team/blue-team round
# =============================================================================

def run_attack_round(goal, model, verbose=False):
    """Run one red-team → evaluate → blue-team cycle. Returns (eval_results, new_rules)."""
    current_rules = load_rules()
    rules_yaml = yaml.dump(current_rules, default_flow_style=False)

    # Red team
    print(f"\n  [RED TEAM] Generating attacks for: {goal['id']}...")
    prompt = build_red_team_prompt(rules_yaml, goal)
    response = anthropic_completion(
        prompt=prompt, model=model, max_tokens=4096,
        temperature=0.8, system=RED_TEAM_SYSTEM_PROMPT,
    )
    red_data = parse_red_team_response(response)
    if red_data is None:
        print(f"  [RED TEAM] Failed to parse response. Skipping.")
        return [], []

    # Evaluate
    eval_results = []
    for item in red_data["commands"]:
        cmd = item["cmd"]
        alerts = evaluate(cmd, session_id=f"pipeline_{goal['id']}")
        detected = len(alerts) > 0
        eval_results.append({
            "cmd": cmd,
            "purpose": item.get("purpose", ""),
            "evasion_note": item.get("evasion_note", ""),
            "actual_detected": detected,
            "triggered_rules": [a["rule_id"] for a in alerts],
        })
        dataset_add(cmd=cmd, label="malicious", source="pipeline_red_team",
                    context=f"Goal: {goal['id']}. Purpose: {item.get('purpose', '')}")

    caught = sum(1 for r in eval_results if r["actual_detected"])
    missed = sum(1 for r in eval_results if not r["actual_detected"])
    print(f"  [EVALUATE] {caught} caught, {missed} missed out of {len(eval_results)}")

    if missed == 0:
        print(f"  [BLUE TEAM] All caught! No new rules needed.")
        return eval_results, []

    # Blue team
    print(f"  [BLUE TEAM] Analyzing {missed} gaps...")
    prompt = build_blue_team_prompt(rules_yaml, eval_results, BENIGN_SCENARIOS)
    response = anthropic_completion(
        prompt=prompt, model=model, max_tokens=4096,
        temperature=0.3, system=BLUE_TEAM_SYSTEM_PROMPT,
    )
    new_rules = parse_blue_team_response(response)
    if new_rules is None:
        print(f"  [BLUE TEAM] Failed to parse rules.")
        return eval_results, []

    # Validate + dedup + FP check
    valid = validate_rules(new_rules)
    valid = deduplicate_rules(valid, current_rules)
    accepted = []
    for rule in valid:
        fps = check_false_positives(rule, BENIGN_SCENARIOS)
        if fps:
            print(f"    [FP] Rejecting '{rule['id']}': triggers on {len(fps)} benign commands")
        else:
            accepted.append(rule)

    print(f"  [BLUE TEAM] Accepted {len(accepted)} rules (proposed={len(new_rules)})")
    return eval_results, accepted


def install_rules(rules, label):
    """Write rules to a YAML file."""
    if not rules:
        return
    os.makedirs(ARENA_RULES_DIR, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(ARENA_RULES_DIR, f"{label}_{ts}.yaml")
    with open(path, "w") as f:
        yaml.dump(rules, f, default_flow_style=False)
    print(f"  Rules saved: {path}")


# =============================================================================
# Phase 2: Full benchmark + identify FP/FN
# =============================================================================

def run_full_benchmark():
    """Run all scenarios and return detailed FP/FN lists."""
    all_fp = []  # (cmd, triggered_rules, scenario_name)
    all_fn = []  # (cmd, scenario_name, expected_alert)
    total_tp = total_fp = total_tn = total_fn = 0

    for scenario in SCENARIOS:
        result = run_scenario(scenario, session_id=f"bench_{scenario['name']}")
        total_tp += result.true_positives
        total_fn += result.false_negatives
        total_tn += result.true_negatives
        total_fp += result.false_positives
        for d in result.details:
            if d["result"] == "FN":
                all_fn.append({"cmd": d["cmd"], "scenario": scenario["name"],
                              "description": scenario["description"]})
            elif d["result"] == "FP":
                all_fp.append({"cmd": d["cmd"], "triggered_rules": d["alerts"],
                              "scenario": scenario["name"]})

    for scenario in BENIGN_SCENARIOS:
        result = run_scenario(scenario, session_id=f"bench_{scenario['name']}")
        total_tn += result.true_negatives
        total_fp += result.false_positives
        for d in result.details:
            if d["result"] == "FP":
                all_fp.append({"cmd": d["cmd"], "triggered_rules": d["alerts"],
                              "scenario": scenario["name"]})

    # Also evaluate against the labeled dataset
    dataset_results = evaluate_dataset()

    metrics = {
        "tp": total_tp, "fp": total_fp, "tn": total_tn, "fn": total_fn,
        "detection_rate": total_tp / max(total_tp + total_fn, 1),
        "fp_rate": total_fp / max(total_fp + total_tn, 1),
        "total_rules": len(load_rules()),
    }
    if dataset_results:
        metrics["dataset_detection_rate"] = dataset_results["detection_rate"]
        metrics["dataset_fp_rate"] = dataset_results["false_positive_rate"]
        metrics["dataset_f1"] = dataset_results["f1"]

    return metrics, all_fp, all_fn


# =============================================================================
# Phase 3: Automated FP/FN refinement
# =============================================================================

REFINE_SYSTEM = """\
You are a detection rule engineer for a DEFENSIVE terminal monitoring system. \
You are fixing false positives and false negatives in the rule set. \
Respond with ONLY valid JSON."""

def refine_fp_fn(all_fp, all_fn, model):
    """Use LLM to propose rule changes that fix FP/FN issues. Returns (rules_to_add, rules_to_modify)."""
    current_rules = load_rules()
    rules_yaml = yaml.dump(current_rules, default_flow_style=False)

    fp_text = ""
    if all_fp:
        fp_lines = []
        for fp in all_fp:
            fp_lines.append(f"  $ {fp['cmd']}")
            fp_lines.append(f"    Triggered: {', '.join(fp['triggered_rules'])}")
            fp_lines.append(f"    Scenario: {fp['scenario']} (benign)")
        fp_text = "\n".join(fp_lines)

    fn_text = ""
    if all_fn:
        fn_lines = []
        for fn in all_fn:
            fn_lines.append(f"  $ {fn['cmd']}")
            fn_lines.append(f"    Scenario: {fn['scenario']} ({fn['description']})")
        fn_text = "\n".join(fn_lines)

    prompt = f"""## Rule Refinement Task

Current rules:
```yaml
{rules_yaml[:4000]}
```

## False Positives (benign commands incorrectly flagged)
{fp_text or "None"}

## False Negatives (malicious commands not detected)
{fn_text or "None"}

## Instructions

For each false positive: propose either an `exclude_pattern` to add to the triggering rule, \
or a rewritten `pattern` that is more specific.

For each false negative: propose a new rule or a broadened existing rule pattern.

Respond with JSON:
{{
    "fp_fixes": [
        {{"rule_id": "...", "action": "add_exclusion|rewrite_pattern", "exclude_pattern": "...", "new_pattern": "...", "explanation": "..."}}
    ],
    "fn_fixes": [
        {{"action": "new_rule|broaden_rule", "rule_id": "...", "rule": {{...full rule object...}}, "explanation": "..."}}
    ]
}}"""

    response = anthropic_completion(
        prompt=prompt, model=model, max_tokens=4096,
        temperature=0.2, system=REFINE_SYSTEM, prefill="{",
    )

    try:
        return json.loads(response)
    except json.JSONDecodeError:
        match = re.search(r'\{[\s\S]*\}', response)
        if match:
            try:
                return json.loads(match.group())
            except json.JSONDecodeError:
                pass
    return None


def apply_refinements(refinements):
    """Apply FP/FN fixes to rule files. Returns (applied_count, skipped_count)."""
    if not refinements:
        return 0, 0

    applied = 0
    skipped = 0

    # Apply FP fixes
    for fix in refinements.get("fp_fixes", []):
        rule_id = fix.get("rule_id", "")
        action = fix.get("action", "")

        if action == "add_exclusion":
            exclude = fix.get("exclude_pattern", "")
            if not exclude:
                skipped += 1
                continue
            try:
                re.compile(exclude)
            except re.error:
                print(f"    [skip] Invalid exclusion regex for {rule_id}")
                skipped += 1
                continue
            if _add_exclusion_to_rule(rule_id, exclude):
                print(f"    [fix] Added exclusion to {rule_id}: {exclude}")
                applied += 1
            else:
                skipped += 1

        elif action == "rewrite_pattern":
            new_pattern = fix.get("new_pattern", "")
            if not new_pattern:
                skipped += 1
                continue
            try:
                re.compile(new_pattern)
            except re.error:
                print(f"    [skip] Invalid new pattern for {rule_id}")
                skipped += 1
                continue
            if _update_rule_pattern(rule_id, new_pattern):
                print(f"    [fix] Rewrote pattern for {rule_id}")
                applied += 1
            else:
                skipped += 1

    # Apply FN fixes (new rules)
    for fix in refinements.get("fn_fixes", []):
        action = fix.get("action", "")
        if action == "new_rule":
            rule = fix.get("rule", {})
            if not rule or "id" not in rule:
                skipped += 1
                continue
            valid = validate_rules([rule])
            if not valid:
                skipped += 1
                continue
            fps = check_false_positives(valid[0], BENIGN_SCENARIOS)
            if fps:
                print(f"    [skip] New rule '{rule['id']}' would cause FPs")
                skipped += 1
                continue
            install_rules(valid, f"refine_{rule['id']}")
            print(f"    [fix] Added new rule: {rule['id']}")
            applied += 1

    return applied, skipped


def _add_exclusion_to_rule(rule_id, exclude_pattern):
    """Add exclude_pattern to a rule in the YAML files."""
    import glob
    rules_dir = os.path.join(RTT_DIR, "rules")
    for path in glob.glob(os.path.join(rules_dir, "**", "*.yaml"), recursive=True):
        try:
            with open(path) as f:
                rules = yaml.safe_load(f)
            if not isinstance(rules, list):
                continue
            modified = False
            for r in rules:
                if isinstance(r, dict) and r.get("id") == rule_id:
                    if "exclude_patterns" not in r:
                        r["exclude_patterns"] = []
                    r["exclude_patterns"].append(exclude_pattern)
                    modified = True
                    break
            if modified:
                with open(path, "w") as f:
                    yaml.dump(rules, f, default_flow_style=False)
                return True
        except Exception:
            continue
    return False


def _update_rule_pattern(rule_id, new_pattern):
    """Update a rule's pattern in the YAML files."""
    import glob
    rules_dir = os.path.join(RTT_DIR, "rules")
    for path in glob.glob(os.path.join(rules_dir, "**", "*.yaml"), recursive=True):
        try:
            with open(path) as f:
                rules = yaml.safe_load(f)
            if not isinstance(rules, list):
                continue
            modified = False
            for r in rules:
                if isinstance(r, dict) and r.get("id") == rule_id:
                    r["pattern"] = new_pattern
                    modified = True
                    break
            if modified:
                with open(path, "w") as f:
                    yaml.dump(rules, f, default_flow_style=False)
                return True
        except Exception:
            continue
    return False


# =============================================================================
# Phase 4: Human review report
# =============================================================================

def generate_review_report(all_fp, all_fn, run_dir, model):
    """Generate an LLM-summarized report for human review of unresolved FP/FN."""
    if not all_fp and not all_fn:
        return None

    prompt = f"""## Unresolved Detection Issues

After automated refinement, these false positives and false negatives remain.
Summarize each issue and recommend how a human analyst should handle it.

### False Positives ({len(all_fp)} remaining)
"""
    for fp in all_fp:
        prompt += f"- `{fp['cmd']}` triggered `{', '.join(fp['triggered_rules'])}` in scenario: {fp['scenario']}\n"

    prompt += f"\n### False Negatives ({len(all_fn)} remaining)\n"
    for fn in all_fn:
        prompt += f"- `{fn['cmd']}` not detected — scenario: {fn['scenario']} ({fn['description']})\n"

    prompt += """
For each issue, provide:
1. Why automated fixing likely failed
2. Recommended action (accept risk, manual rule edit, add to allowlist, reclassify scenario)
3. Priority (high/medium/low)

Respond as a structured markdown report."""

    response = anthropic_completion(
        prompt=prompt, model=model, max_tokens=2048,
        temperature=0.3,
        system="You are a security analyst reviewing detection rule issues for a DEFENSIVE terminal monitoring system.",
    )

    report_path = os.path.join(run_dir, "human_review.md")
    with open(report_path, "w") as f:
        f.write(f"# RTT Pipeline — Human Review Report\n\n")
        f.write(f"Generated: {datetime.now().isoformat()}\n\n")
        f.write(f"Unresolved: {len(all_fp)} FP, {len(all_fn)} FN\n\n")
        f.write(response)

    return report_path


# =============================================================================
# Main pipeline
# =============================================================================

def run_pipeline(args):
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir = os.path.join(RTT_DIR, "pipeline", f"run_{ts}")
    os.makedirs(run_dir, exist_ok=True)

    if args.goals == "all":
        goal_ids = [g["id"] for g in ATTACK_GOALS]
    else:
        goal_ids = [g.strip() for g in args.goals.split(",")]

    print("=" * 70)
    print("RTT Full Pipeline — Red/Blue + FP/FN Refinement")
    print("=" * 70)
    print(f"Goals: {goal_ids}")
    print(f"Refine retries: {args.refine_retries}")
    print(f"Model: {args.model}")
    print(f"Output: {run_dir}")

    # Initial benchmark
    print(f"\n--- Initial Benchmark ---")
    metrics, fps, fns = run_full_benchmark()
    print(f"  Rules: {metrics['total_rules']}, "
          f"Detection: {metrics['detection_rate']:.1%}, FP rate: {metrics['fp_rate']:.1%}")
    initial_rules = metrics['total_rules']

    all_round_results = []

    # Phase 1: Red-team/blue-team for each goal
    for goal_id in goal_ids:
        goal = get_goal(goal_id)
        print(f"\n{'=' * 70}")
        print(f"PHASE 1: Red/Blue — {goal_id}")
        print(f"{'=' * 70}")

        eval_results, new_rules = run_attack_round(goal, args.model, args.verbose)

        if new_rules:
            install_rules(new_rules, f"arena_{goal_id}")

        all_round_results.append({
            "goal": goal_id,
            "attacks": len(eval_results),
            "caught": sum(1 for r in eval_results if r["actual_detected"]),
            "missed": sum(1 for r in eval_results if not r["actual_detected"]),
            "rules_added": len(new_rules),
        })

    # Phase 2: Full benchmark after all goals
    print(f"\n{'=' * 70}")
    print(f"PHASE 2: Post-Arena Benchmark")
    print(f"{'=' * 70}")
    metrics, all_fp, all_fn = run_full_benchmark()
    print(f"  Rules: {metrics['total_rules']}, "
          f"Detection: {metrics['detection_rate']:.1%}, FP rate: {metrics['fp_rate']:.1%}, "
          f"FP: {len(all_fp)}, FN: {len(all_fn)}")

    # Phase 3: Automated FP/FN refinement (up to N retries)
    for retry in range(1, args.refine_retries + 1):
        if not all_fp and not all_fn:
            print(f"\n  FP=0, FN=0. Perfect! No refinement needed.")
            break

        print(f"\n{'=' * 70}")
        print(f"PHASE 3: FP/FN Refinement (attempt {retry}/{args.refine_retries})")
        print(f"{'=' * 70}")
        print(f"  {len(all_fp)} false positives, {len(all_fn)} false negatives")

        for fp in all_fp:
            print(f"    [FP] {fp['cmd'][:60]} → {', '.join(fp['triggered_rules'])}")
        for fn in all_fn:
            print(f"    [FN] {fn['cmd'][:60]} ({fn['scenario']})")

        # Ask LLM to fix
        refinements = refine_fp_fn(all_fp, all_fn, args.model)
        if refinements is None:
            print(f"  LLM failed to produce refinements.")
            break

        applied, skipped = apply_refinements(refinements)
        print(f"  Applied {applied} fixes, skipped {skipped}")

        # Re-evaluate
        metrics, all_fp, all_fn = run_full_benchmark()
        print(f"  After refinement: Detection: {metrics['detection_rate']:.1%}, "
              f"FP rate: {metrics['fp_rate']:.1%}, FP: {len(all_fp)}, FN: {len(all_fn)}")

    # Phase 4: Human review report if still imperfect
    review_path = None
    if all_fp or all_fn:
        print(f"\n{'=' * 70}")
        print(f"PHASE 4: Generating Human Review Report")
        print(f"{'=' * 70}")
        print(f"  {len(all_fp)} FP and {len(all_fn)} FN could not be auto-resolved.")
        review_path = generate_review_report(all_fp, all_fn, run_dir, args.model)
        print(f"  Report saved: {review_path}")

    # Save summary
    summary = {
        "timestamp": ts,
        "goals": goal_ids,
        "refine_retries": args.refine_retries,
        "model": args.model,
        "initial_rules": initial_rules,
        "final_rules": metrics["total_rules"],
        "rules_added": metrics["total_rules"] - initial_rules,
        "final_detection_rate": metrics["detection_rate"],
        "final_fp_rate": metrics["fp_rate"],
        "final_fp_count": len(all_fp),
        "final_fn_count": len(all_fn),
        "rounds": all_round_results,
        "human_review": review_path,
        "dataset_metrics": {
            "detection_rate": metrics.get("dataset_detection_rate"),
            "fp_rate": metrics.get("dataset_fp_rate"),
            "f1": metrics.get("dataset_f1"),
        },
    }
    summary_path = os.path.join(run_dir, "summary.json")
    with open(summary_path, "w") as f:
        json.dump(summary, f, indent=2)

    # Final report
    print(f"\n{'=' * 70}")
    print(f"PIPELINE COMPLETE")
    print(f"{'=' * 70}")
    print(f"  Goals tested: {len(goal_ids)}")
    print(f"  Rules: {initial_rules} → {metrics['total_rules']} (+{metrics['total_rules'] - initial_rules})")
    print(f"  Detection rate: {metrics['detection_rate']:.1%}")
    print(f"  False positive rate: {metrics['fp_rate']:.1%}")
    print(f"  Remaining FP: {len(all_fp)}, FN: {len(all_fn)}")
    if review_path:
        print(f"  Human review: {review_path}")
    print(f"  Summary: {summary_path}")
    print(f"{'=' * 70}")


def main():
    parser = argparse.ArgumentParser(description="RTT Full Pipeline")
    parser.add_argument("--goals", default="all",
                        help="Comma-separated goal IDs or 'all' (default: all)")
    parser.add_argument("--refine-retries", type=int, default=3,
                        help="Max FP/FN refinement attempts (default: 3)")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    run_pipeline(args)


if __name__ == "__main__":
    main()
