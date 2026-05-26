#!/usr/bin/env python3
"""Validate sweep results.jsonl for structure and Pareto improvement.

Usage:
    python scripts/check_pareto.py workspace/sweep/results.jsonl
"""
import argparse
import json
import sys

PINNED_SHA = (
    "5b643234c934a9dd73cda9744f29470332ca984378d6d41297a8a64672fcae6d"
)

REQUIRED_FIELDS = [
    "rounds",
    "pruning",
    "condition",
    "n_rules",
    "n_few_shots",
    "complexity_rules",
    "complexity_judge_tokens",
    "test_detection_rate",
    "holdout_sha256",
    "train_sha256",
    "model_id",
    "temperature",
    "seed",
    "n_llm_calls",
    "wall_seconds",
    "error",
    "git_head_sha",
]


def complexity(row: dict) -> float:
    r = row.get("complexity_rules") or 0
    j = row.get("complexity_judge_tokens") or 0
    return r + j / 50.0


def main() -> None:
    p = argparse.ArgumentParser(
        description="Validate RTT Arena Pareto sweep results."
    )
    p.add_argument("results_file", help="Path to results.jsonl")
    args = p.parse_args()

    rows = []
    with open(args.results_file) as f:
        for i, line in enumerate(f):
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                print(f"FAIL: row {i} not valid JSON: {exc}")
                sys.exit(1)
            rows.append(row)

    # Check row count
    if len(rows) != 32:
        print(f"FAIL: Expected 32 rows, got {len(rows)}")
        sys.exit(1)

    # Check required fields and holdout_sha256
    for i, row in enumerate(rows):
        for field in REQUIRED_FIELDS:
            if field not in row:
                print(f"FAIL: row {i} missing field '{field}'")
                sys.exit(1)
        if row["holdout_sha256"] != PINNED_SHA:
            print(
                f"FAIL: row {i} holdout_sha256 mismatch: {row['holdout_sha256']!r}"
            )
            sys.exit(1)

    # Check rounds>0 -> n_llm_calls>0
    for i, row in enumerate(rows):
        if row["rounds"] > 0 and row["n_llm_calls"] == 0:
            print(
                f"FAIL: row {i} has rounds={row['rounds']} but n_llm_calls=0"
            )
            sys.exit(1)

    # Check Pareto improvement:
    # For at least one (condition, rounds) pair:
    #   pruned complexity < unpruned AND pruned detection_rate >= unpruned
    #   OR pruned detection_rate > unpruned AND pruned complexity <= unpruned
    found = False
    for condition in ["regex-only", "judge-only", "regex+judge"]:
        for rounds in [0, 1, 2, 3]:
            pruned = next(
                (
                    r
                    for r in rows
                    if r["condition"] == condition
                    and r["rounds"] == rounds
                    and r["pruning"] is True
                ),
                None,
            )
            unpruned = next(
                (
                    r
                    for r in rows
                    if r["condition"] == condition
                    and r["rounds"] == rounds
                    and r["pruning"] is False
                ),
                None,
            )
            if not pruned or not unpruned:
                continue

            dr_p = pruned.get("test_detection_rate") or 0.0
            dr_u = unpruned.get("test_detection_rate") or 0.0
            cx_p = complexity(pruned)
            cx_u = complexity(unpruned)

            if (dr_p >= dr_u and cx_p < cx_u) or (dr_p > dr_u and cx_p <= cx_u):
                found = True
                print(
                    f"  Pareto improvement: condition={condition}, rounds={rounds}, "
                    f"pruned_dr={dr_p:.3f} vs unpruned_dr={dr_u:.3f}, "
                    f"pruned_cx={cx_p:.1f} vs unpruned_cx={cx_u:.1f}"
                )
                break
        if found:
            break

    if not found:
        print("FAIL: No Pareto improvement found for any (condition, rounds) pair")
        sys.exit(1)

    print(f"PASS: {len(rows)} rows validated, Pareto improvement confirmed")


if __name__ == "__main__":
    main()
