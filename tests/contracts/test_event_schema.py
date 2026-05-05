"""Every record in ``dataset/labeled_commands.jsonl`` must parse as a
valid ``CommandEvent`` (modulo the labelling-only fields that are not
part of the wire shape).

If a record fails to parse, that is a real-world finding — either the
contract is wrong or the dataset is malformed. The test surfaces it
loudly rather than silently coercing.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rtt.contracts import CommandEvent

REPO_ROOT = Path(__file__).resolve().parents[2]
DATASET = REPO_ROOT / "dataset" / "labeled_commands.jsonl"

# Fields the labeller adds that are not part of the on-the-wire CommandEvent
# (they describe ground truth, not the event itself).
LABEL_ONLY_FIELDS = {"label", "source", "context", "rule_id", "tags"}


def _load_records() -> list[dict]:
    if not DATASET.exists():
        pytest.skip(f"dataset not present at {DATASET}")
    out = []
    with DATASET.open() as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            out.append(json.loads(line))
    return out


def test_dataset_records_parse_as_command_events() -> None:
    records = _load_records()
    assert records, "dataset is empty"

    failures: list[tuple[int, str]] = []
    for i, raw in enumerate(records):
        # Strip labelling fields. Synthesize the hook-side fields the
        # dataset doesn't carry so we can validate the event-shape contract.
        wire = {k: v for k, v in raw.items() if k not in LABEL_ONLY_FIELDS}
        wire.setdefault("session_id", "dataset")
        wire.setdefault("user", "dataset")
        wire.setdefault("cwd", "/")
        wire.setdefault("tty", "dataset")
        try:
            CommandEvent.model_validate(wire)
        except Exception as exc:  # noqa: BLE001 — we want every failure
            failures.append((i, repr(exc)))

    assert not failures, f"{len(failures)}/{len(records)} records failed: {failures[:3]}"


def test_command_event_round_trips_canonical_z_form() -> None:
    """Producers must round-trip to the canonical ``...Z`` wire form, not ``+00:00``."""
    e = CommandEvent.model_validate(
        {
            "ts": "2026-03-30T00:26:02.847060+00:00",
            "session_id": "s",
            "user": "u",
            "cwd": "/",
            "tty": "t",
            "cmd": "ls",
        }
    )
    out = e.model_dump(mode="json")
    assert out["ts"].endswith("Z"), out["ts"]
    assert "+00:00" not in out["ts"], out["ts"]
