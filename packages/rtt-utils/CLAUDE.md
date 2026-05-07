# rtt-utils

## Purpose
Shared LLM API wrappers and cost tracking. Temporary home of `llm_api.py` until PR-B extracts it to the dedicated `rtt-llm` package.

## No sibling dependencies
Leaf node in the utility dependency tree — depends only on external libraries (anthropic, openai).

## What lives here
- `llm_api.py` — unified client for Anthropic, OpenAI, and OpenRouter; handles retries, streaming, model routing
- `api_cost_tracker.py` — per-session token and cost accounting; writes summaries to the cost log

## What does NOT live here
- Evaluation logic of any kind
- `rtt-llm` (dedicated LLM package) — that is PR-B's responsibility

## Usage note
All packages that need LLM calls (`rtt-arena`, `rtt-diff`) import from `rtt-utils`. Do not add direct `anthropic` or `openai` imports elsewhere.

## Dependency tier
Tier 1 — no monorepo siblings depend on fewer packages.
