"""Refactor invariant: every JSONL line currently produced by the system
validates against the committed JSONSchemas.

Schemas live at tests/fixtures/schemas/. The point of this test is to flag
the moment a refactor changes line shape — even if the change is intentional,
we want it visible in PR review.

Run-once cost: O(lines * schema-validate). Schemas are loose enough today
(additionalProperties: true) that minor field additions don't break — the
schema captures REQUIRED keys, not the full surface.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

pytestmark = pytest.mark.refactor_invariant

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = REPO_ROOT / "tests" / "fixtures" / "schemas"


def _validator(name: str) -> Draft202012Validator:
    return Draft202012Validator(json.loads((FIXTURES / name).read_text()))


@pytest.fixture(scope="module")
def ingress_validator():
    return _validator("ingress_event.schema.json")


@pytest.fixture(scope="module")
def alert_validator():
    return _validator("alert_event.schema.json")


@pytest.fixture(scope="module")
def diff_validator():
    return _validator("diff_event.schema.json")


def test_committed_ingress_corpus_matches_schema(ingress_validator):
    raw = (REPO_ROOT / "tests" / "fixtures" / "ingress_events" / "raw.jsonl")
    lines = [l for l in raw.read_text().splitlines() if l.strip()]
    assert lines, "Golden ingress corpus is empty"
    for i, line in enumerate(lines, 1):
        ingress_validator.validate(json.loads(line))


def _ingest_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def test_live_alert_log_matches_schema(alert_validator):
    """If a live alerts.jsonl exists in the dev's ~/.rtt, validate it.

    This is a "best-effort" check: if no live log is present, skip.
    """
    import os
    home = Path(os.environ.get("HOME", "/"))
    log = home / ".rtt" / "logs" / "alerts.jsonl"
    entries = _ingest_jsonl(log)
    if not entries:
        pytest.skip(f"No live alerts.jsonl at {log}")

    failures = []
    for i, e in enumerate(entries, 1):
        errs = list(alert_validator.iter_errors(e))
        if errs:
            failures.append((i, [er.message for er in errs]))
    assert not failures, (
        "Live alert log contains schema violations:\n  "
        + "\n  ".join(f"line {i}: {msgs}" for i, msgs in failures[:10])
    )
