"""L1: snapshot test of the canonicalized ingress corpus.

Companion to `test_ingress_schema.py`. The schema check catches shape drift;
this catches semantic drift — same shape, wrong content for the same input.

We avoid syrupy here because the canonical golden is a hand-versioned file
(committed at tests/fixtures/ingress_events/golden.jsonl). Treating it as a
plain fixture lets a reviewer diff the exact bytes in PR review, which is
more legible than a per-test ambr file. syrupy is still imported by the
project for the future case where a test wants ad-hoc snapshots.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytestmark = pytest.mark.l1

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _canonicalize(line: str) -> dict:
    e = json.loads(line)
    for volatile in ("ts", "tty", "user", "cwd"):
        e.pop(volatile, None)
    return e


def test_canonicalized_corpus_matches_golden():
    raw_lines = (FIXTURES / "ingress_events" / "raw.jsonl").read_text().splitlines()
    golden_lines = (FIXTURES / "ingress_events" / "golden.jsonl").read_text().splitlines()

    canonical = [
        json.dumps(_canonicalize(line), ensure_ascii=False, sort_keys=True)
        for line in raw_lines
        if line.strip()
    ]
    golden = [g for g in golden_lines if g.strip()]

    # Both are derived from the same recording, so length must match exactly.
    assert len(canonical) == len(golden), (
        f"Canonicalized raw corpus has {len(canonical)} lines but golden has "
        f"{len(golden)} lines. If you intentionally regenerated the corpus, "
        "rebuild golden.jsonl alongside raw.jsonl."
    )

    diffs = []
    for i, (c, g) in enumerate(zip(canonical, golden)):
        if c != g:
            diffs.append((i, g, c))
    assert not diffs, "Snapshot drift:\n" + "\n".join(
        f"  line {i}:\n    golden:   {g}\n    actual:   {c}" for i, g, c in diffs[:10]
    )
