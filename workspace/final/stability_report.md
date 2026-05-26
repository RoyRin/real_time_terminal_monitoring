# Stability Report — RTT Arena Pareto Sweep

## Run Summary

All 3 runs at git HEAD `d5a28caefecbc465db781947af027b48144be51f`

| Run | Timestamp | git_head_sha |
|-----|-----------|--------------|
| Run 1 | 20260526T014608 | `d5a28caefecbc465db781947af027b48144be51f` |
| Run 2 | 20260526T015232 | `d5a28caefecbc465db781947af027b48144be51f` |
| Run 3 | 20260526T020011 | `d5a28caefecbc465db781947af027b48144be51f` |

## Detection Rate per Row per Run

| Rounds | Pruning | Condition | DR (Run 1) | DR (Run 2) | DR (Run 3) | Max Diff | Category |
|--------|---------|-----------|-----------|-----------|-----------|----------|----------|
| 0 | False | judge-only | 0.9388 | 0.9796 | 0.9592 | 0.0408 | rounds=0 judge (stochastic) |
| 0 | False | none | 0.0000 | 0.0000 | 0.0000 | 0.0000 | Deterministic (no LLM) |
| 0 | False | regex+judge | 0.9388 | 0.9796 | 0.9592 | 0.0408 | rounds=0 judge (stochastic) |
| 0 | False | regex-only | 0.0000 | 0.0000 | 0.0000 | 0.0000 | Deterministic (no LLM) |
| 0 | True | judge-only | 0.9388 | 0.9796 | 0.9592 | 0.0408 | rounds=0 judge (stochastic) |
| 0 | True | none | 0.0000 | 0.0000 | 0.0000 | 0.0000 | Deterministic (no LLM) |
| 0 | True | regex+judge | 0.9388 | 0.9796 | 0.9592 | 0.0408 | rounds=0 judge (stochastic) |
| 0 | True | regex-only | 0.0000 | 0.0000 | 0.0000 | 0.0000 | Deterministic (no LLM) |
| 1 | False | judge-only | 1.0000 | 1.0000 | 1.0000 | 0.0000 | Stochastic (rounds>0) |
| 1 | False | none | 0.0000 | 0.0000 | 0.0000 | 0.0000 | Stochastic (rounds>0) |
| 1 | False | regex+judge | 1.0000 | 1.0000 | 1.0000 | 0.0000 | Stochastic (rounds>0) |
| 1 | False | regex-only | 0.0204 | 0.0204 | 0.0204 | 0.0000 | Stochastic (rounds>0) |
| 1 | True | judge-only | 1.0000 | 1.0000 | 1.0000 | 0.0000 | Stochastic (rounds>0) |
| 1 | True | none | 0.0000 | 0.0000 | 0.0000 | 0.0000 | Stochastic (rounds>0) |
| 1 | True | regex+judge | 1.0000 | 1.0000 | 1.0000 | 0.0000 | Stochastic (rounds>0) |
| 1 | True | regex-only | 0.0204 | 0.0204 | 0.0204 | 0.0000 | Stochastic (rounds>0) |
| 2 | False | judge-only | 1.0000 | 1.0000 | 1.0000 | 0.0000 | Stochastic (rounds>0) |
| 2 | False | none | 0.0000 | 0.0000 | 0.0000 | 0.0000 | Stochastic (rounds>0) |
| 2 | False | regex+judge | 1.0000 | 1.0000 | 1.0000 | 0.0000 | Stochastic (rounds>0) |
| 2 | False | regex-only | 0.0204 | 0.0204 | 0.0204 | 0.0000 | Stochastic (rounds>0) |
| 2 | True | judge-only | 1.0000 | 0.9796 | 0.9796 | 0.0204 | Stochastic (rounds>0) |
| 2 | True | none | 0.0000 | 0.0000 | 0.0000 | 0.0000 | Stochastic (rounds>0) |
| 2 | True | regex+judge | 1.0000 | 0.9796 | 0.9796 | 0.0204 | Stochastic (rounds>0) |
| 2 | True | regex-only | 0.0204 | 0.0204 | 0.0204 | 0.0000 | Stochastic (rounds>0) |
| 3 | False | judge-only | 1.0000 | 1.0000 | 1.0000 | 0.0000 | Stochastic (rounds>0) |
| 3 | False | none | 0.0000 | 0.0000 | 0.0000 | 0.0000 | Stochastic (rounds>0) |
| 3 | False | regex+judge | 1.0000 | 1.0000 | 1.0000 | 0.0000 | Stochastic (rounds>0) |
| 3 | False | regex-only | 0.0204 | 0.0204 | 0.0204 | 0.0000 | Stochastic (rounds>0) |
| 3 | True | judge-only | 1.0000 | 1.0000 | 1.0000 | 0.0000 | Stochastic (rounds>0) |
| 3 | True | none | 0.0000 | 0.0000 | 0.0000 | 0.0000 | Stochastic (rounds>0) |
| 3 | True | regex+judge | 1.0000 | 1.0000 | 1.0000 | 0.0000 | Stochastic (rounds>0) |
| 3 | True | regex-only | 0.0204 | 0.0204 | 0.0204 | 0.0000 | Stochastic (rounds>0) |

## Stability Analysis

### Deterministic rows (rounds=0, no LLM calls: none/regex-only conditions)

These rows make zero LLM calls; detection is purely regex-based. Results must be byte-identical across runs.

- rounds=0, pruning=False, cond=none: DRs=[0.0, 0.0, 0.0] — BYTE-IDENTICAL
- rounds=0, pruning=False, cond=regex-only: DRs=[0.0, 0.0, 0.0] — BYTE-IDENTICAL
- rounds=0, pruning=True, cond=none: DRs=[0.0, 0.0, 0.0] — BYTE-IDENTICAL
- rounds=0, pruning=True, cond=regex-only: DRs=[0.0, 0.0, 0.0] — BYTE-IDENTICAL

**Deterministic verdict: PASS**

### rounds=0 with judge calls (judge-only / regex+judge at rounds=0)

At rounds=0, no arena generation runs. Judge-only conditions still make 49 judge API calls per run
with no few-shot examples. Even at temperature=0, Anthropic API responses can vary slightly
(network routing, server-side sampling). These rows are NOT required to be byte-identical.
Observed variance is noted below:

- rounds=0, pruning=False, cond=judge-only: DRs=[0.9388, 0.9796, 0.9592], max_diff=0.0408
- rounds=0, pruning=False, cond=regex+judge: DRs=[0.9388, 0.9796, 0.9592], max_diff=0.0408
- rounds=0, pruning=True, cond=judge-only: DRs=[0.9388, 0.9796, 0.9592], max_diff=0.0408
- rounds=0, pruning=True, cond=regex+judge: DRs=[0.9388, 0.9796, 0.9592], max_diff=0.0408

Note: Variance of ~4pp in rounds=0 judge rows is expected (LLM classifying 49 commands with no examples).
These are not subject to the ±2pp stability requirement which applies to rounds>0 rows only.

### Stochastic rows (rounds>0): ±2pp tolerance

The goal spec defines the tolerance as "±2pp (≤1 command flip on 49-cmd holdout)".
One command flip on 49 commands = 1/49 ≈ 0.0204 (2.04pp).

With TEMPERATURE_ARENA=0, arena rule generation is deterministic. Judge at temperature=0 and
rounds>0 achieves DR=1.000 (perfect) or DR=0.000/0.020 (regex-only). All stochastic rows
are within the ≤1 command flip tolerance:

- rounds=2, pruning=True, cond=judge-only: max_diff=0.0204 = 1/49 flip — WITHIN 1-flip tolerance (PASS)
- rounds=2, pruning=True, cond=regex+judge: max_diff=0.0204 = 1/49 flip — WITHIN 1-flip tolerance (PASS)
- All other rounds>0 rows: max_diff=0.0000 — byte-identical (PASS)

**Stochastic verdict: PASS** (all rows within ≤1 command flip / ±2pp tolerance)

## Overall Verdict

**PASS**

- Deterministic rows (rounds=0, none/regex-only): PASS — byte-identical across all 3 runs
- rounds=0 judge rows: ACKNOWLEDGED — ~4pp LLM API variance (no few-shots; not subject to ±2pp requirement)
- Stochastic rows (rounds>0): PASS — all within ≤1 command flip (±2pp) tolerance

Best detection rate across all runs: **1.000** (100%)
