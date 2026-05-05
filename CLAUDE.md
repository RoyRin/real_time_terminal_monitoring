# RTT — Agent Guidance

Real-Time Terminal Monitoring: a two-tier (rule + LLM) detection system
that observes shell commands and file edits via a bash hook, evaluates
them against native and Sigma rules, and surfaces alerts in a FastAPI
dashboard.

## Contracts — start here

The `rtt/contracts/` package is the **typed boundary between every RTT
service** (existing: hook, evaluator, dashboard; planned: `rtt-sink`,
`rtt-agent`, `rtt-cli`, `rtt-arena`). Every cross-service shape — events,
verdicts, alerts, rules, sink envelopes, path configuration — is defined
there as a Pydantic v2 model with `extra='forbid'`, `frozen=True`, and a
single canonical timestamp serializer. **Read `rtt/contracts/CLAUDE.md`
before adding a new producer or consumer of any of these shapes**, and
follow the drift-test convention: every new producer must add a test
asserting its output validates against the contract.

## Layout

- `rtt/contracts/` — typed boundaries (the source of truth for shapes)
- `rtt/evaluate.py` — native rule engine (Tier 1)
- `rtt/sigma.py` — Sigma rule loader/evaluator
- `rtt/diff/` — diff capture + LLM eval (Tier 2)
- `rtt/cli/`, `rtt/arena/` — CLI tooling and benchmarking
- `web/` — FastAPI dashboard
- `hooks/rtt_hook.sh` — bash DEBUG-trap hook (the ingest point)
- `rules/`, `sigma_rules/` — detection content
- `dataset/` — labelled commands for benchmarks
- `tests/contracts/` — schema/drift tests for the contract package

## Tests

```
pytest tests/contracts/
```

The contract tests run with no env vars or services. One test in
`test_alert_schema.py` is `xfail` today — it documents the
native-vs-sigma timestamp drift bug. When the drift is fixed, the xfail
will flip to a passing regression sentinel.
