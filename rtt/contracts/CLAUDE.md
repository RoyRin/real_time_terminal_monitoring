# rtt/contracts — the typed boundary between every RTT service

This package is the **architectural foundation** of the repo. Every
cross-service shape — events from the hook, verdicts from evaluators,
alerts persisted to disk, rule definitions, sink envelopes, path
configuration — is defined here as a Pydantic v2 model.

If two components disagree about a shape, the contract is right and they
are wrong.

## Why this exists

The audit found that six components silently read and rewrite
`commands.jsonl`, `diffs.jsonl`, and `alerts.jsonl` with no schema
owner. Drift goes undetected until something breaks downstream — for
example, native rules and sigma rules currently emit different timestamp
formats, and the dashboard silently swallows the resulting `ValueError`,
making sigma alerts disappear.

This package fixes that by giving every shape a single, versioned,
testable definition.

## Conventions

- **Pydantic v2 only.** Every model sets
  `model_config = ConfigDict(extra='forbid', frozen=True)`.
  - `extra='forbid'` is non-negotiable — it catches the class of bug where
    one producer adds a field and every consumer silently ignores it (the
    `userResourceId` Skill-Networks bug).
  - `frozen=True` is non-negotiable — events and verdicts are
    append-only ground truth; mutation in-flight is always a bug.
- **Timestamps are `datetime`, not `str`.** All serialization goes
  through `serialize_utc` (in `events.py`) which emits exactly one wire
  form: `YYYY-MM-DDTHH:MM:SS[.ffffff]Z`. No `+00:00`. No double-suffix.
- **Every type carries `schema_version: int = 1`.** Bump on any breaking
  change; ship a migration adapter in the same PR.
- **JSON Schema is exported via `Model.model_json_schema()`.** Do not
  hand-write JSON Schema anywhere else in the repo.

## Versioning rule

A breaking change is any change that would cause an existing valid
record to stop validating, OR any change that adds a required field, OR
any rename. All three require:

1. Bump `SCHEMA_VERSION` in `events.py`.
2. Add a migration adapter (`migrate_v{N}_to_v{N+1}(record: dict) -> dict`)
   in the affected module.
3. Update every test fixture to the new shape AND keep one fixture at
   the old shape, asserting the migration adapter handles it.

Adding an optional field with a default, or relaxing a validator, is
non-breaking and does not require a version bump.

## Drift-test convention

**Any new producer of a contract type MUST add a test that asserts its
output validates.** No exceptions.

The pattern is in `tests/contracts/test_alert_schema.py`: import the
producer, make it produce a real record, call `Model.model_validate(...)`.
If the producer needs fixtures or env vars, gate the test with
`pytest.skip` — but the test must exist.

When two producers exist for the same type, add a *cross-producer
shape* test: produce one record from each, assert they agree on the
serialized form. This is what would have caught the timestamp drift
before it hit production.

## Boundary enforcement

`rtt.contracts` is the boundary; the boundary is enforced inside the
producers, not in some central middleware. The proof-of-life enforcement
lives at `rtt/evaluate.py:log_alerts`: every alert is wrapped in
`Alert.model_validate(...)` before write, and rejects increment a
counter (`INVALID_ALERTS_REJECTED`) so the bug becomes observable
instead of silent.

When refactoring a producer to use the contract:

1. Replace the ad-hoc dict construction with the contract's constructor.
2. Use `model.model_dump(mode="json")` for the JSONL write so the
   serializer canonicalizes timestamps, enums, etc.
3. Add the producer's drift test per the convention above.
4. Delete any local timestamp-formatting code; it's redundant.

## What is NOT in this package

- **Sigma rule shapes.** Sigma is an external standard with its own ad
  hoc fields per rule; this package only owns RTT-internal contracts.
  Sigma input is converted to `Alert` at the producer's boundary
  (`rtt/sigma.py`).
- **Database schemas.** The contracts are wire/file shapes. If the
  future `rtt-sink` chooses Postgres, its schema is derived from these
  but lives next to the sink.
- **Service-specific config.** Things like `RTT_API_HOST` (a hook
  detail) stay in the hook. `RttPaths` is here because every service
  needs it.
