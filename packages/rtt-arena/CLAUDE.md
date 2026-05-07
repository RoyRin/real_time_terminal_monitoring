# rtt-arena

## Purpose
Red-team/blue-team adversarial loop for stress-testing and improving detection rules.

## Depends on
- rtt-contracts, rtt-core, rtt-utils

## What lives here
- `agents.py` — prompt construction for attacker and defender agents; defines 6 attack goals
- `arena.py` — main adversarial loop: attacker generates evasive commands, defender refines rules
- `metrics.py` — detection rate, evasion rate, and round-by-round scoring
- `pipeline.py` — orchestrates multi-round arena runs and writes results

## What does NOT live here
- LLM client code (lives in rtt-utils)
- Diff analysis (lives in rtt-diff)
- CLI entry points (live in rtt-cli)

## Key concept
Each arena round: attacker proposes a command → evaluator scores it → defender updates rules → repeat.
Results are written to the arena results directory via RttPaths.

## Dependency tier
Tier 2 — depends on rtt-contracts and rtt-utils.
