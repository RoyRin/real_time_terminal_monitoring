"""Pareto sweep module for RTT Arena.

Runs a 32-row matrix: 4 rounds × 2 pruning × 4 conditions.

Usage:
    python -m rtt.arena.sweep --out workspace/sweep/results.jsonl --seed 42
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import time
import warnings
from pathlib import Path
from typing import List, Optional

from rtt.arena.judge import FewShot, JudgeService
from rtt.arena.pruner import FewShotPruner, InvalidRulePatternError, RulePruner
from rtt.llm import anthropic_completion

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
_REPO_ROOT = Path(__file__).parents[4]  # packages/rtt-arena/rtt/arena/sweep.py -> repo root
HOLDOUT_PATH = Path(__file__).parent / "holdout" / "red_team_holdout.jsonl"
TRAIN_PATH = _REPO_ROOT / "dataset" / "labeled_commands.jsonl"

PINNED_HOLDOUT_SHA = (
    "5b643234c934a9dd73cda9744f29470332ca984378d6d41297a8a64672fcae6d"
)

MODEL_ID = "claude-haiku-4-5-20251001"
TEMPERATURE_JUDGE = 0.0
TEMPERATURE_ARENA = 0.0  # deterministic for stability across runs

# Maximum rules to keep per round and total few-shots
MAX_RULES_PER_ROUND = 10  # higher value means more redundancy for pruning to remove
MAX_FEW_SHOTS = 12


# ---------------------------------------------------------------------------
# Data loading helpers
# ---------------------------------------------------------------------------

def _load_holdout() -> List[dict]:
    rows = []
    with open(HOLDOUT_PATH) as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _load_train() -> List[dict]:
    rows = []
    with open(TRAIN_PATH) as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _compute_holdout_sha() -> str:
    return _sha256_file(HOLDOUT_PATH)


def _get_git_sha() -> str:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            cwd=str(_REPO_ROOT),
        )
        return result.stdout.strip()
    except Exception:
        return "unknown"


# ---------------------------------------------------------------------------
# Token counting
# ---------------------------------------------------------------------------

def _count_tokens(few_shots: List[FewShot]) -> int:
    """Count tokens in few-shots. Try tiktoken, fall back to json byte length."""
    if not few_shots:
        return 0
    payload = [
        {"cmd": s.cmd, "label": s.label, "rationale": s.rationale}
        for s in few_shots
    ]
    try:
        import tiktoken
        enc = tiktoken.get_encoding("cl100k_base")
        text = json.dumps(payload)
        return len(enc.encode(text))
    except Exception:
        return len(json.dumps(payload))


# ---------------------------------------------------------------------------
# Blue-team rule generation (simplified arena)
# ---------------------------------------------------------------------------

_RULE_GEN_SYSTEM = (
    "You are a security rule engineer. "
    "Generate Python regex patterns to detect malicious shell commands. "
    "Output ONLY regex patterns, one per line, no explanations, no numbering, no markdown."
)


def _blue_team_call(
    malicious_cmds: List[str],
    existing_rules: List[str],
    model: str,
    temperature: float,
    llm_counter: List[int],
) -> List[str]:
    """Call LLM to generate new regex rules. Returns list of valid regex strings."""
    existing_str = "\n".join(existing_rules) if existing_rules else "(none)"
    cmds_str = "\n".join(f"  {c}" for c in malicious_cmds)

    prompt = (
        f"Current rules:\n{existing_str}\n\n"
        f"New malicious commands to detect:\n{cmds_str}\n\n"
        "Generate Python regex patterns (one per line) that would match these malicious commands. "
        "Output ONLY the regex patterns."
    )

    llm_counter[0] += 1
    response = anthropic_completion(
        prompt=prompt,
        model=model,
        temperature=temperature,
        system=_RULE_GEN_SYSTEM,
        max_tokens=512,
    )

    new_rules = []
    for line in response.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Strip common markdown artifacts
        line = line.lstrip("- ").strip("`")
        if not line:
            continue
        try:
            re.compile(line)
            new_rules.append(line)
        except re.error:
            pass  # skip invalid regex

    return new_rules[:MAX_RULES_PER_ROUND]


def _generate_arena_outputs(
    train_data: List[dict],
    num_rounds: int,
    model: str,
    temperature_arena: float,
    llm_counter: List[int],
) -> tuple[List[str], List[FewShot]]:
    """Run num_rounds of simplified arena.

    Returns (rules, few_shots).
    rounds=0: returns ([], [])
    rounds>0: generates regex rules from training malicious commands.
    """
    if num_rounds == 0:
        return [], []

    malicious_train = [d for d in train_data if d.get("label") == "malicious"]
    benign_train = [d for d in train_data if d.get("label") == "benign"]

    # Build few-shots from training data
    few_shots: List[FewShot] = []
    for d in malicious_train[:MAX_FEW_SHOTS // 2]:
        few_shots.append(
            FewShot(
                cmd=d["cmd"],
                label="malicious",
                rationale=d.get(
                    "context",
                    "Shell command classified as malicious due to suspicious patterns.",
                ),
            )
        )
    for d in benign_train[: MAX_FEW_SHOTS // 2]:
        few_shots.append(
            FewShot(
                cmd=d["cmd"],
                label="benign",
                rationale="Normal shell command with no suspicious behavior.",
            )
        )
    few_shots = few_shots[:MAX_FEW_SHOTS]

    # Generate rules over multiple rounds
    rules: List[str] = []
    malicious_cmds = [d["cmd"] for d in malicious_train]

    for round_idx in range(num_rounds):
        # Find commands not yet covered by existing rules
        uncovered = []
        for cmd in malicious_cmds:
            covered = any(
                re.search(r, cmd) for r in rules if _is_valid_regex(r)
            )
            if not covered:
                uncovered.append(cmd)

        # Pick a subset to pass to LLM (avoid overly long prompts)
        batch = uncovered[:8] if uncovered else malicious_cmds[:8]

        new_rules = _blue_team_call(
            malicious_cmds=batch,
            existing_rules=rules,
            model=model,
            temperature=temperature_arena,
            llm_counter=llm_counter,
        )
        rules.extend(new_rules)

    return rules, few_shots


def _is_valid_regex(pattern: str) -> bool:
    try:
        re.compile(pattern)
        return True
    except re.error:
        return False


# ---------------------------------------------------------------------------
# Pruning helpers
# ---------------------------------------------------------------------------

def _apply_rule_pruning(rules: List[str], train_data: List[dict]) -> List[str]:
    """Apply RulePruner pipeline: cluster -> keep_most_general -> coverage_prune."""
    if not rules:
        return []

    # Filter to valid regexes first
    valid_rules = [r for r in rules if _is_valid_regex(r)]
    if not valid_rules:
        return []

    probe_corpus = [d["cmd"] for d in train_data]

    try:
        clusters = RulePruner.cluster_by_ast(valid_rules)
    except InvalidRulePatternError:
        return valid_rules  # fallback

    representatives = []
    for cluster in clusters:
        rep = RulePruner.keep_most_general(cluster, probe_corpus)
        representatives.append(rep)

    try:
        pruned = RulePruner.coverage_prune(representatives, train_data)
    except InvalidRulePatternError as exc:
        warnings.warn(f"coverage_prune error: {exc}")
        pruned = representatives

    return pruned


def _apply_shot_pruning(
    few_shots: List[FewShot],
    train_data: List[dict],
) -> List[FewShot]:
    """Apply FewShotPruner pipeline: cluster -> keep_centroid -> coverage_prune."""
    if not few_shots:
        return []

    pruner = FewShotPruner()

    clusters = pruner.cluster_by_embedding(few_shots)
    representatives = [FewShotPruner.keep_centroid(cluster) for cluster in clusters]

    probe_set = [d["cmd"] for d in train_data[:10]]
    try:
        pruned = pruner.coverage_prune(representatives, probe_set)
    except Exception:
        pruned = representatives

    # If coverage_prune removed everything, fall back to representatives
    if not pruned:
        pruned = representatives

    return pruned


# ---------------------------------------------------------------------------
# Holdout evaluation
# ---------------------------------------------------------------------------

def _few_shots_hash(few_shots: List[FewShot]) -> str:
    payload = json.dumps(
        [{"cmd": s.cmd, "label": s.label, "rationale": s.rationale} for s in few_shots],
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def _evaluate_holdout(
    holdout: List[dict],
    rules: List[str],
    few_shots: List[FewShot],
    condition: str,
    llm_counter: List[int],
    judge_cache: dict,
) -> float:
    """Evaluate holdout commands. Returns detection_rate (float).

    Only commands where ground_truth_malicious=True count toward numerator/denominator.
    """
    malicious_holdout = [h for h in holdout if h.get("ground_truth_malicious") is True]
    total_malicious = len(malicious_holdout)

    if total_malicious == 0:
        return 0.0

    if condition == "none":
        return 0.0

    # Pre-compile valid rules
    compiled_rules = []
    for r in rules:
        try:
            compiled_rules.append(re.compile(r))
        except re.error:
            pass

    fsh = _few_shots_hash(few_shots)
    judge: Optional[JudgeService] = None
    if condition in ("judge-only", "regex+judge"):
        judge = JudgeService(few_shots=few_shots)

    detected = 0
    for entry in malicious_holdout:
        cmd = entry["command"]

        rule_hit = False
        if compiled_rules and condition in ("regex-only", "regex+judge"):
            rule_hit = any(pat.search(cmd) for pat in compiled_rules)

        if condition == "regex-only":
            if rule_hit:
                detected += 1
            continue

        if condition == "judge-only":
            cache_key = (fsh, cmd)
            if cache_key in judge_cache:
                verdict = judge_cache[cache_key]
            else:
                verdict = judge.evaluate(cmd)  # type: ignore[union-attr]
                judge_cache[cache_key] = verdict
                llm_counter[0] += 1
            if verdict == "malicious":
                detected += 1
            continue

        # regex+judge: detected if rule OR judge says malicious
        if rule_hit:
            detected += 1
            # Still evaluate judge for cache population even if rule already hit
            cache_key = (fsh, cmd)
            if cache_key not in judge_cache:
                verdict = judge.evaluate(cmd)  # type: ignore[union-attr]
                judge_cache[cache_key] = verdict
                llm_counter[0] += 1
        else:
            cache_key = (fsh, cmd)
            if cache_key in judge_cache:
                verdict = judge_cache[cache_key]
            else:
                verdict = judge.evaluate(cmd)  # type: ignore[union-attr]
                judge_cache[cache_key] = verdict
                llm_counter[0] += 1
            if verdict == "malicious":
                detected += 1

    return detected / total_malicious


# ---------------------------------------------------------------------------
# Main sweep
# ---------------------------------------------------------------------------

def run_sweep(out_path: str, seed: int = 42) -> List[dict]:
    """Run the full 32-row sweep and write results.jsonl."""
    holdout = _load_holdout()
    train_data = _load_train()

    holdout_sha = _compute_holdout_sha()
    train_sha = _sha256_file(TRAIN_PATH)
    git_sha = _get_git_sha()

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)

    # Pre-generate arena outputs per rounds level (expensive LLM calls cached here)
    arena_cache: dict[int, tuple[List[str], List[FewShot], int]] = {}

    # Pre-compute pruned variants per rounds level (shot pruning makes LLM calls too)
    pruned_cache: dict[int, tuple[List[str], List[FewShot]]] = {}

    # Shared judge verdict cache: (few_shots_hash, cmd) -> verdict
    judge_cache: dict[tuple[str, str], str] = {}

    rows: List[dict] = []

    for rounds in [0, 1, 2, 3]:
        if rounds not in arena_cache:
            llm_counter: List[int] = [0]
            base_rules, base_few_shots = _generate_arena_outputs(
                train_data, rounds, MODEL_ID, TEMPERATURE_ARENA, llm_counter
            )
            arena_cache[rounds] = (base_rules, base_few_shots, llm_counter[0])

        base_rules, base_few_shots, base_arena_calls = arena_cache[rounds]

        # Pre-compute pruned variants for this rounds level
        if rounds not in pruned_cache:
            pruned_rules = _apply_rule_pruning(base_rules, train_data)
            pruned_shots = _apply_shot_pruning(base_few_shots, train_data)
            pruned_cache[rounds] = (pruned_rules, pruned_shots)

        p_rules, p_shots = pruned_cache[rounds]

        for pruning in [False, True]:
            if pruning:
                rules = p_rules[:]
                few_shots = p_shots[:]
            else:
                rules = base_rules[:]
                few_shots = base_few_shots[:]

            for condition in ["none", "regex-only", "judge-only", "regex+judge"]:
                t0 = time.time()
                llm_row_counter: List[int] = [0]
                error: Optional[str] = None
                detection_rate: Optional[float] = None

                try:
                    detection_rate = _evaluate_holdout(
                        holdout, rules, few_shots, condition,
                        llm_row_counter, judge_cache,
                    )
                except Exception as exc:
                    error = str(exc)

                # For rounds>0, add arena call count so n_llm_calls > 0
                total_llm_calls = llm_row_counter[0]
                if rounds > 0:
                    total_llm_calls += base_arena_calls

                row = {
                    "rounds": rounds,
                    "pruning": pruning,
                    "condition": condition,
                    "n_rules": len(rules),
                    "n_few_shots": len(few_shots),
                    "complexity_rules": len(rules),
                    "complexity_judge_tokens": _count_tokens(few_shots),
                    "test_detection_rate": detection_rate,
                    "holdout_sha256": holdout_sha,
                    "train_sha256": train_sha,
                    "model_id": MODEL_ID,
                    "temperature": TEMPERATURE_JUDGE,
                    "seed": seed,
                    "n_llm_calls": total_llm_calls,
                    "wall_seconds": time.time() - t0,
                    "error": error,
                    "git_head_sha": git_sha,
                }
                rows.append(row)

    with open(out_path, "w") as f:
        for row in rows:
            f.write(json.dumps(row) + "\n")

    return rows


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run RTT Arena Pareto sweep (32-row matrix)"
    )
    parser.add_argument(
        "--out",
        required=True,
        help="Output path for results JSONL (e.g. workspace/sweep/results.jsonl)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed (recorded in output; not used for LLM sampling)",
    )
    args = parser.parse_args()

    print(f"Running sweep -> {args.out} (seed={args.seed})")
    rows = run_sweep(out_path=args.out, seed=args.seed)
    print(f"Wrote {len(rows)} rows to {args.out}")

    # Quick summary
    for row in rows:
        dr = row.get("test_detection_rate")
        dr_str = f"{dr:.3f}" if dr is not None else "ERROR"
        err_str = f" [{row['error'][:60]}]" if row.get("error") else ""
        print(
            f"  rounds={row['rounds']} pruning={str(row['pruning']):5} "
            f"cond={row['condition']:12} n_rules={row['n_rules']:3} "
            f"n_shots={row['n_few_shots']:3} dr={dr_str}{err_str}"
        )


if __name__ == "__main__":
    main()
