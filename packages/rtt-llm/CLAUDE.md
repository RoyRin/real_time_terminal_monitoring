# rtt-llm

LLM API adapters for RTT. Single home for all provider wrappers.

## Public surface

`rtt.llm` exports:
- `anthropic_completion(...)` — Anthropic Claude API with retries
- `anthropic_continue(...)` — continue mode with prefill
- `anthropic_messages(...)` — messages format API
- `anthropic_stream(...)` — streaming completions
- `anthropic_batch_submit_and_wait(...)` — batch API
- `openai_completion(...)` — OpenAI chat completions
- `openai_messages(...)`, `openai_stream(...)`
- `openrouter_completion(...)`, `openrouter_messages(...)`
- `get_anthropic_key()`, `get_anthropic_low_prio_key()`
- `get_openai_key()`, `get_openrouter_key()`
- `check_api_keys()` — validate all keys
- `get_available_models()` — return model lists by provider

## Supported providers
- Anthropic (Claude)
- OpenAI
- OpenRouter

## Key locations
Keys are read from `RttPaths.from_env().secrets_dir` (or `$RTT_DIR/secrets/` by default):
- `anthropic.key` — Anthropic API key
- `anthropic_low_prio.key` — Low-priority Anthropic key
- `openai.key` — OpenAI API key
- `openrouter__mats.key` — OpenRouter key

## Dependency tier
Tier 1 (peer to rtt-core). Depends on rtt-contracts only.
