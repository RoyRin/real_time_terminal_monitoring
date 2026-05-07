# rtt-core

## Purpose
Pure evaluation engine and I/O shim. Matches commands against native and Sigma rules and emits alerts.

## Depends on
- rtt-contracts

## What lives here
- `core/evaluator.py` — pure `evaluate(command, session_id, native_rules, sigma_rules, history, ts) -> list[Alert]`; no I/O
- `sigma.py` — Sigma rule loader and evaluator
- `evaluate.py` — I/O shim: loads rules at module level, calls core, logs alerts; also hosts backward-compat shims (`load_rules()`, `evaluate_single_rule()`) for benchmark.py, arena.py, dataset.py

## What does NOT live here
- CLI / console scripts
- Arena or dataset tooling
- Dashboard or web layer
- LLM client

## Key invariants
- `core/evaluator.py` must import nothing that does file I/O at call time
- `importlib.reload()` of `evaluate.py` re-executes `_paths = RttPaths.from_env()` — keep module-level init reload-safe

## Dependency tier
Tier 1 — depends only on rtt-contracts.
