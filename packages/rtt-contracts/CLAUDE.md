# rtt-contracts

## Purpose
Pydantic v2 data models and centralized path configuration. Foundation layer — no sibling package dependencies.

## What lives here
- `models.py` — CommandEvent, Alert, Rule, Verdict, Severity and all shared data models
- `config.py` — RttPaths (single source of truth for all runtime paths), PROJECT_ROOT, SECRETS_DIR

## What does NOT live here
- Evaluation logic or rule matching
- LLM calls
- CLI entry points
- Any I/O beyond reading env vars

## Key patterns
- All models use `model_config = ConfigDict(extra="forbid", frozen=True)`
- `schema_version: int = 1` on every persisted model
- `RttPaths.from_env()` resolves paths from `RTT_BASE_DIR` env var (defaults to `~/.rtt`)
- No other package should define `RTT_DIR =`, `RULES_DIR =`, or `LOGS_DIR =` constants

## Dependency tier
Tier 0 — nothing in the monorepo depends on fewer packages than this.
