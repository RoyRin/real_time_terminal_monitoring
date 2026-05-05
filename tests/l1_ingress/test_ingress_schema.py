"""L1: every line of the committed ingress corpus must validate against the
JSONSchema at tests/fixtures/schemas/ingress_event.schema.json.

This is half of the "schema + snapshot dual check" verification idiom:

  - Schema check catches shape drift (a refactor renames a field, adds a
    required key, narrows a type).
  - Snapshot check (test_ingress_snapshot.py) catches semantic drift (the
    same shape, different content for the same input).

You need BOTH because either one alone is gameable: a refactor can change
field names (schema-only catches), or a refactor can preserve schema while
silently dropping unicode characters (snapshot catches).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

pytestmark = pytest.mark.l1

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.fixture(scope="module")
def ingress_validator():
    schema_path = FIXTURES / "schemas" / "ingress_event.schema.json"
    schema = json.loads(schema_path.read_text())
    return Draft202012Validator(schema)


def test_raw_corpus_validates(ingress_validator):
    raw = (FIXTURES / "ingress_events" / "raw.jsonl").read_text().splitlines()
    assert len(raw) >= 50, "Golden ingress corpus must have >= 50 lines"
    failures = []
    for i, line in enumerate(raw, 1):
        if not line.strip():
            continue
        event = json.loads(line)
        errors = list(ingress_validator.iter_errors(event))
        if errors:
            failures.append((i, [e.message for e in errors], event))
    assert not failures, "Schema violations:\n" + "\n".join(
        f"  line {i}: {msgs} :: {evt}" for i, msgs, evt in failures[:10]
    )


def test_corpus_covers_required_shapes():
    """The golden corpus must exercise tricky shapes (pipes, heredocs,
    unicode, embedded quotes, multi-line). If a refactor narrows the corpus,
    this test catches it before merge.
    """
    raw = (FIXTURES / "ingress_events" / "raw.jsonl").read_text()
    cmds = [json.loads(l)["cmd"] for l in raw.splitlines() if l.strip()]

    # Note: the DEBUG trap fires per *simple command*, so pipelines and
    # `&&`-chains are split at the hook layer — pipes/`&&` never appear in
    # a single line. That's a property of the ingress format itself, and
    # part of the "pipeline blind spot" gap captured under coverage_map.
    must_cover = {
        "heredoc-shape": any("HEREDOC" in c or "<<-" in c for c in cmds),
        "unicode": any(any(ord(ch) > 127 for ch in c) for c in cmds),
        "embedded-quotes": any('\\"' in c for c in cmds),
        "subshell": any("$(" in c for c in cmds),
        "redirect": any(">" in c or "<" in c for c in cmds),
        "loop": any("for " in c or "while " in c for c in cmds),
    }
    missing = [k for k, v in must_cover.items() if not v]
    assert not missing, f"Golden corpus is missing shapes: {missing}"
