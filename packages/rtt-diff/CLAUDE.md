# rtt-diff

## Purpose
LLM-based file diff analysis. Called by the bash hook after file edits to assess whether changes look malicious.

## Depends on
- rtt-contracts, rtt-utils

## What lives here
- `eval.py` — background diff evaluator; reads git diffs and dispatches to LLM
- `prompts.py` — single source of truth for `DIFF_EVAL_SYSTEM_PROMPT`

## Assessment levels
| Level | Meaning |
|---|---|
| `benign` | Normal file edit |
| `notable` | Unusual but not clearly harmful |
| `suspicious` | Warrants review |
| `malicious` | Active threat indicator |

## What does NOT live here
- LLM client (rtt-utils)
- Evaluation of shell commands (rtt-core)

## Integration
The bash hook runs diff evaluation asynchronously in the background so it does not block the terminal.

## Dependency tier
Tier 2 — depends on rtt-contracts and rtt-utils.
