# rtt-cli

## Purpose
All user-facing console scripts. Thin wrappers that wire together the library packages and expose them as commands.

## Depends on
- rtt-contracts, rtt-core, rtt-arena, rtt-diff, rtt-utils

## Console scripts (9 total)
| Script | Description |
|---|---|
| `rtt-evaluate` | Evaluate a single command |
| `rtt-analyze` | Analyze session history |
| `rtt-search` | Search alert logs |
| `rtt-benchmark` | Run rule benchmarks |
| `rtt-behavior` | Behavior profiling |
| `rtt-dataset` | Dataset management |
| `rtt-summarize-diffs` | Summarize diff evaluations |
| `rtt-arena` | Launch adversarial arena loop |
| `rtt-pipeline` | Run full pipeline |

## What does NOT live here
- Evaluation logic (rtt-core)
- LLM client (rtt-utils)
- Web dashboard (services/rtt-dashboard)

## Dependency tier
Tier 3 — depends on all library tiers below it.
