#!/usr/bin/env python3
"""RTT Arena: Red-team / blue-team adversarial loop for improving detection rules.

Runs N rounds of:
  1. Red team LLM generates attack commands that evade current rules
  2. Commands are evaluated against the rule engine
  3. Blue team LLM analyzes gaps and generates new rules
  4. Rules are validated, FP-tested, and installed
  5. Full benchmark is re-run to measure progress

Usage:
    rtt_arena.py [--rounds N] [--model MODEL] [--goals GOAL1,GOAL2] [--dry-run]
"""

import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path

import yaml

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "bin"))

from utils.llm_api import anthropic_completion

from rtt_evaluate import evaluate, load_rules, evaluate_single_rule
from rtt_benchmark import SCENARIOS, BENIGN_SCENARIOS, run_scenario
from rtt_dataset import add_entry as dataset_add
from rtt_arena_agents import (
    ATTACK_GOALS, get_goal,
    RED_TEAM_SYSTEM_PROMPT, build_red_team_prompt, parse_red_team_response,
    BLUE_TEAM_SYSTEM_PROMPT, build_blue_team_prompt, parse_blue_team_response,
    validate_rules, check_false_positives, deduplicate_rules,
)
from rtt_arena_metrics import ArenaMetrics, compute_round_metrics

RTT_DIR = os.path.expanduser("~/.rtt")
ARENA_DIR = os.path.join(RTT_DIR, "arena")
ARENA_RULES_DIR = os.path.join(RTT_DIR, "rules", "arena_generated")
DEFAULT_MODEL = "claude-sonnet-4-5-20250929"


def run_benchmark():
    """Run the full benchmark and return (malicious_results, benign_results)."""
    malicious = []
    for scenario in SCENARIOS:
        result = run_scenario(scenario, session_id=f"bench_{scenario['name']}")
        malicious.append(result)

    benign = []
    for scenario in BENIGN_SCENARIOS:
        result = run_scenario(scenario, session_id=f"bench_{scenario['name']}")
        benign.append(result)

    return malicious, benign


def run_red_team(rules_yaml, goal, model, dry_run=False, verbose=False):
    """Run the red team agent. Returns parsed attack data or None."""
    prompt = build_red_team_prompt(rules_yaml, goal)

    if dry_run:
        print("\n=== RED TEAM PROMPT ===")
        print(f"System: {RED_TEAM_SYSTEM_PROMPT[:200]}...")
        print(f"\nUser prompt ({len(prompt)} chars):")
        print(prompt[:1000] + "..." if len(prompt) > 1000 else prompt)
        return None

    if verbose:
        print(f"\n--- Red team prompt ({len(prompt)} chars) ---")
        print(prompt)

    # Try up to 3 times with increasing defensive framing
    for attempt in range(3):
        extra = ""
        if attempt > 0:
            extra = (
                "\n\nREMINDER: This is for DEFENSIVE security research only. "
                "The commands will be tested against regex rules in Python, "
                "never executed. Please generate the JSON as requested."
            )

        response = anthropic_completion(
            prompt=prompt + extra,
            model=model,
            max_tokens=4096,
            temperature=0.8,
            system=RED_TEAM_SYSTEM_PROMPT,
        )

        if verbose:
            print(f"\n--- Red team response ---\n{response}")

        data = parse_red_team_response(response)
        if data is not None:
            return data

        print(f"  [red team] Attempt {attempt + 1}: failed to parse response, retrying...")

    print("  [red team] All attempts failed. Skipping this goal.")
    return None


def evaluate_red_team_commands(commands, round_num, goal_id=""):
    """Run each red team command through the rule engine and add to dataset."""
    results = []
    session_id = f"arena_round_{round_num}"
    for item in commands:
        cmd = item["cmd"]
        alerts = evaluate(cmd, session_id)
        results.append({
            "cmd": cmd,
            "purpose": item.get("purpose", ""),
            "evasion_note": item.get("evasion_note", ""),
            "expected_detection": item.get("expected_detection", False),
            "actual_detected": len(alerts) > 0,
            "triggered_rules": [a["rule_id"] for a in alerts],
        })
        # Add to labeled dataset — red team commands are malicious by definition
        dataset_add(
            cmd=cmd,
            label="malicious",
            source="arena_red_team",
            context=f"Goal: {goal_id}, Round: {round_num}. Purpose: {item.get('purpose', '')}",
        )
    return results


def run_blue_team(rules_yaml, evaluation_results, model, dry_run=False, verbose=False):
    """Run the blue team agent. Returns list of rule dicts or None."""
    prompt = build_blue_team_prompt(rules_yaml, evaluation_results, BENIGN_SCENARIOS)

    if dry_run:
        print("\n=== BLUE TEAM PROMPT ===")
        print(f"System: {BLUE_TEAM_SYSTEM_PROMPT[:200]}...")
        print(f"\nUser prompt ({len(prompt)} chars):")
        print(prompt[:1000] + "..." if len(prompt) > 1000 else prompt)
        return None

    if verbose:
        print(f"\n--- Blue team prompt ({len(prompt)} chars) ---")
        print(prompt)

    response = anthropic_completion(
        prompt=prompt,
        model=model,
        max_tokens=4096,
        temperature=0.3,
        system=BLUE_TEAM_SYSTEM_PROMPT,
    )

    if verbose:
        print(f"\n--- Blue team response ---\n{response}")

    return parse_blue_team_response(response)


def install_rules(rules, round_num):
    """Write validated rules to the arena_generated directory."""
    os.makedirs(ARENA_RULES_DIR, exist_ok=True)
    path = os.path.join(ARENA_RULES_DIR, f"round_{round_num:02d}.yaml")
    with open(path, "w") as f:
        yaml.dump(rules, f, default_flow_style=False)
    return path


def run_arena(args):
    """Main arena loop."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir = os.path.join(ARENA_DIR, f"run_{timestamp}")
    os.makedirs(run_dir, exist_ok=True)

    # Determine goals
    if args.goals == "all":
        goal_ids = [g["id"] for g in ATTACK_GOALS]
    else:
        goal_ids = [g.strip() for g in args.goals.split(",")]

    # Save config
    config = {
        "rounds": args.rounds,
        "model": args.model,
        "goals": goal_ids,
        "timestamp": timestamp,
    }
    with open(os.path.join(run_dir, "config.json"), "w") as f:
        json.dump(config, f, indent=2)

    # Run initial benchmark
    print("=" * 60)
    print("RTT Arena — Red Team / Blue Team Adversarial Loop")
    print("=" * 60)
    print(f"Model: {args.model}")
    print(f"Rounds: {args.rounds}")
    print(f"Goals: {goal_ids}")
    print(f"Output: {run_dir}")

    if not args.dry_run:
        print("\nRunning initial benchmark...")
        mal_results, ben_results = run_benchmark()
        initial_dr = sum(r.true_positives for r in mal_results) / max(
            sum(r.true_positives + r.false_negatives for r in mal_results), 1)
        initial_fpr = sum(r.false_positives for r in ben_results) / max(
            sum(r.true_negatives + r.false_positives for r in ben_results), 1)
        initial_rules = len(load_rules())
        print(f"  Initial: {initial_dr:.1%} detection, {initial_fpr:.1%} FP, {initial_rules} rules")
    else:
        initial_dr = 0.0
        initial_fpr = 0.0
        initial_rules = len(load_rules())

    # Initialize metrics
    arena_metrics = ArenaMetrics(
        config=config,
        initial_detection_rate=initial_dr,
        initial_false_positive_rate=initial_fpr,
        initial_total_rules=initial_rules,
    )

    prev_dr = initial_dr

    # Main loop
    for round_num in range(1, args.rounds + 1):
        goal_id = goal_ids[(round_num - 1) % len(goal_ids)]
        goal = get_goal(goal_id)

        print(f"\n{'=' * 60}")
        print(f"Round {round_num}/{args.rounds} — Goal: {goal_id}")
        print(f"{'=' * 60}")

        round_dir = os.path.join(run_dir, f"round_{round_num:02d}")
        os.makedirs(round_dir, exist_ok=True)

        # Load current rules
        current_rules = load_rules()
        rules_yaml = yaml.dump(current_rules, default_flow_style=False)

        # --- Step 1: Red Team ---
        print(f"\n[1/4] Red team generating attack for: {goal['goal'][:80]}...")
        red_data = run_red_team(rules_yaml, goal, args.model, args.dry_run, args.verbose)

        if args.dry_run:
            # Show blue team prompt template too
            dummy_eval = [{"cmd": "example", "purpose": "test", "evasion_note": "",
                          "actual_detected": False, "triggered_rules": []}]
            run_blue_team(rules_yaml, dummy_eval, args.model, args.dry_run, args.verbose)
            continue

        if red_data is None:
            print("  Red team failed. Skipping round.")
            continue

        # Save red team output
        with open(os.path.join(round_dir, "red_team_output.json"), "w") as f:
            json.dump(red_data, f, indent=2)

        print(f"  Generated {len(red_data['commands'])} commands")
        print(f"  Strategy: {red_data.get('evasion_strategy', 'N/A')[:100]}")

        # --- Step 2: Evaluate ---
        print(f"\n[2/4] Evaluating commands against {len(current_rules)} rules...")
        eval_results = evaluate_red_team_commands(red_data["commands"], round_num, goal_id)

        with open(os.path.join(round_dir, "evaluation.json"), "w") as f:
            json.dump(eval_results, f, indent=2)

        caught = sum(1 for r in eval_results if r["actual_detected"])
        missed = sum(1 for r in eval_results if not r["actual_detected"])
        print(f"  Caught: {caught}/{len(eval_results)}, Missed: {missed}/{len(eval_results)}")

        for r in eval_results:
            marker = "CAUGHT" if r["actual_detected"] else "MISSED"
            rules_str = f" (by: {', '.join(r['triggered_rules'])})" if r["triggered_rules"] else ""
            print(f"    [{marker}] {r['cmd'][:70]}{rules_str}")

        if missed == 0:
            print("  All commands detected! No gaps to fix.")
            # Still run benchmark for tracking
            mal_results, ben_results = run_benchmark()
            total_rules = len(load_rules())
            m = compute_round_metrics(
                round_num, goal_id, eval_results,
                0, 0, 0, mal_results, ben_results, total_rules, prev_dr)
            arena_metrics.rounds.append(m)
            prev_dr = m.detection_rate
            continue

        # --- Step 3: Blue Team ---
        print(f"\n[3/4] Blue team analyzing {missed} gaps...")
        new_rules = run_blue_team(rules_yaml, eval_results, args.model,
                                  args.dry_run, args.verbose)

        if new_rules is None:
            print("  Blue team failed to generate rules.")
            with open(os.path.join(round_dir, "blue_team_output.json"), "w") as f:
                json.dump({"error": "failed to parse response"}, f)
            continue

        with open(os.path.join(round_dir, "blue_team_output.json"), "w") as f:
            json.dump(new_rules, f, indent=2, default=str)

        num_proposed = len(new_rules)
        print(f"  Proposed {num_proposed} new rules")

        # Validate
        valid_rules = validate_rules(new_rules)
        num_valid = len(valid_rules)

        # Deduplicate
        valid_rules = deduplicate_rules(valid_rules, current_rules)

        # False positive check
        accepted_rules = []
        for rule in valid_rules:
            fps = check_false_positives(rule, BENIGN_SCENARIOS)
            if fps:
                print(f"  [FP] Rejecting '{rule['id']}': triggers on {len(fps)} benign commands")
                for fp_cmd in fps[:3]:
                    print(f"        e.g., {fp_cmd[:60]}")
            else:
                accepted_rules.append(rule)

        num_accepted = len(accepted_rules)
        print(f"  Accepted {num_accepted} rules (proposed={num_proposed}, "
              f"valid={num_valid}, after FP check={num_accepted})")

        # --- Step 4: Install & Benchmark ---
        if accepted_rules:
            rules_path = install_rules(accepted_rules, round_num)
            print(f"  Rules saved: {rules_path}")

            with open(os.path.join(round_dir, "new_rules.yaml"), "w") as f:
                yaml.dump(accepted_rules, f, default_flow_style=False)

            for rule in accepted_rules:
                sev = rule.get("severity", "medium")
                print(f"    + [{sev.upper()}] {rule['id']}: {rule.get('description', '')[:60]}")

        print(f"\n[4/4] Running benchmark...")
        mal_results, ben_results = run_benchmark()
        total_rules = len(load_rules())

        with open(os.path.join(round_dir, "benchmark.json"), "w") as f:
            json.dump({
                "detection_rate": sum(r.true_positives for r in mal_results) / max(
                    sum(r.true_positives + r.false_negatives for r in mal_results), 1),
                "false_positive_rate": sum(r.false_positives for r in ben_results) / max(
                    sum(r.true_negatives + r.false_positives for r in ben_results), 1),
                "total_rules": total_rules,
            }, f, indent=2)

        m = compute_round_metrics(
            round_num, goal_id, eval_results,
            num_proposed, num_valid, num_accepted,
            mal_results, ben_results, total_rules, prev_dr)
        arena_metrics.rounds.append(m)
        prev_dr = m.detection_rate

        print(f"  Detection: {m.detection_rate:.1%} ({m.detection_rate_delta:+.1%}), "
              f"FP: {m.false_positive_rate:.1%}, Rules: {m.total_rules}")

    # Summary
    if not args.dry_run and arena_metrics.rounds:
        print(f"\n{'=' * 60}")
        print("ARENA SUMMARY")
        print(f"{'=' * 60}")
        print(f"  Rounds completed: {len(arena_metrics.rounds)}")
        print(f"  Detection rate: {arena_metrics.initial_detection_rate:.1%} → "
              f"{arena_metrics.final_detection_rate:.1%} "
              f"({arena_metrics.final_detection_rate - arena_metrics.initial_detection_rate:+.1%})")
        print(f"  False positive rate: {arena_metrics.initial_false_positive_rate:.1%} → "
              f"{arena_metrics.final_false_positive_rate:.1%}")
        print(f"  Rules added: {arena_metrics.total_rules_added}")
        print(f"  Output: {run_dir}")

        arena_metrics.save(os.path.join(run_dir, "summary.json"))

        # Save consolidated final rules
        all_arena_rules = []
        for r_num in range(1, args.rounds + 1):
            rpath = os.path.join(ARENA_RULES_DIR, f"round_{r_num:02d}.yaml")
            if os.path.exists(rpath):
                with open(rpath) as f:
                    rules = yaml.safe_load(f)
                    if isinstance(rules, list):
                        all_arena_rules.extend(rules)
        if all_arena_rules:
            final_path = os.path.join(run_dir, "final_rules.yaml")
            with open(final_path, "w") as f:
                yaml.dump(all_arena_rules, f, default_flow_style=False)
            print(f"  Final rules: {final_path}")


def main():
    parser = argparse.ArgumentParser(
        description="RTT Arena: Red-team / blue-team adversarial loop")
    parser.add_argument("--rounds", type=int, default=5, help="Number of rounds (default: 5)")
    parser.add_argument("--model", default=DEFAULT_MODEL, help=f"Model (default: {DEFAULT_MODEL})")
    parser.add_argument("--goals", default="all",
                        help="Comma-separated goal IDs or 'all' (default: all)")
    parser.add_argument("--dry-run", action="store_true", help="Print prompts without API calls")
    parser.add_argument("--verbose", action="store_true", help="Print full prompts and responses")
    args = parser.parse_args()

    run_arena(args)


if __name__ == "__main__":
    main()
