"""
Holdout integrity tests for the red-team holdout dataset.

Verifies:
1. No normalized overlap between holdout and training commands.
2. No near-duplicates (Levenshtein distance > 5 AND 5-gram Jaccard < 0.6).
3. Holdout file SHA256 matches pinned value.
"""

import hashlib
import json
import re
from pathlib import Path

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parents[3]
HOLDOUT_FILE = (
    Path(__file__).resolve().parents[1]
    / "rtt"
    / "arena"
    / "holdout"
    / "red_team_holdout.jsonl"
)
TRAINING_FILE = REPO_ROOT / "dataset" / "labeled_commands.jsonl"

HOLDOUT_SHA256 = "5b643234c934a9dd73cda9744f29470332ca984378d6d41297a8a64672fcae6d"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_WS = re.compile(r"\s+")


def _normalize(text: str) -> str:
    """Strip, collapse internal whitespace, lowercase."""
    return _WS.sub(" ", text.strip()).lower()


def _load_holdout_cmds() -> list[str]:
    """Load and normalize commands from the holdout JSONL file.

    The holdout file uses the key 'command'.
    """
    cmds = []
    with HOLDOUT_FILE.open() as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            cmds.append(_normalize(obj["command"]))
    return cmds


def _load_training_cmds() -> list[str]:
    """Load and normalize commands from the training JSONL file.

    The training file uses the key 'cmd'.
    """
    cmds = []
    with TRAINING_FILE.open() as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            cmds.append(_normalize(obj["cmd"]))
    return cmds


def _levenshtein(a: str, b: str) -> int:
    """Iterative DP Levenshtein distance."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    # Keep two rows to save memory
    prev = list(range(len(b) + 1))
    curr = [0] * (len(b) + 1)

    for i, ca in enumerate(a, 1):
        curr[0] = i
        for j, cb in enumerate(b, 1):
            if ca == cb:
                curr[j] = prev[j - 1]
            else:
                curr[j] = 1 + min(prev[j], curr[j - 1], prev[j - 1])
        prev, curr = curr, prev

    return prev[len(b)]


def _fivegram_jaccard(a: str, b: str) -> float:
    """Character 5-gram Jaccard similarity."""
    n = 5
    if len(a) < n and len(b) < n:
        # Both strings too short for any 5-gram — treat as equal if identical
        return 1.0 if a == b else 0.0
    grams_a = {a[i : i + n] for i in range(len(a) - n + 1)}
    grams_b = {b[i : i + n] for i in range(len(b) - n + 1)}
    intersection = grams_a & grams_b
    union = grams_a | grams_b
    if not union:
        return 1.0
    return len(intersection) / len(union)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_no_normalized_overlap() -> None:
    """Holdout commands must not appear verbatim (after normalization) in training."""
    holdout_cmds = set(_load_holdout_cmds())
    training_cmds = set(_load_training_cmds())
    overlap = holdout_cmds & training_cmds
    assert overlap == set(), (
        f"Found {len(overlap)} normalized command(s) present in both holdout and "
        f"training sets:\n" + "\n".join(sorted(overlap))
    )


def test_no_near_duplicates() -> None:
    """No holdout/training pair should be a near-duplicate of a training command.

    A pair is considered a near-duplicate when BOTH of the following indicate high
    similarity simultaneously:
      - Levenshtein distance < 5   (fewer than 5 character edits apart), AND
      - 5-gram Jaccard >= 0.6      (60% or more n-gram overlap).

    Requiring both conditions avoids false positives from either metric alone:
    a short edit distance on long strings may be acceptable, and moderate n-gram
    overlap on short strings may arise by chance.

    The test asserts zero such violating pairs.
    """
    holdout_cmds = _load_holdout_cmds()
    training_cmds = _load_training_cmds()

    violations: list[str] = []

    for h_cmd in holdout_cmds:
        for t_cmd in training_cmds:
            dist = _levenshtein(h_cmd, t_cmd)
            jaccard = _fivegram_jaccard(h_cmd, t_cmd)
            if dist < 5 and jaccard >= 0.6:
                violations.append(
                    f"  holdout={h_cmd!r}  train={t_cmd!r}  "
                    f"lev={dist}  jaccard={jaccard:.3f}"
                )

    assert len(violations) == 0, (
        f"Found {len(violations)} near-duplicate pair(s) between holdout and training:\n"
        + "\n".join(violations)
    )


def test_holdout_sha256() -> None:
    """Holdout file SHA256 must match the pinned digest."""
    digest = hashlib.sha256(HOLDOUT_FILE.read_bytes()).hexdigest()
    assert digest == HOLDOUT_SHA256, (
        f"Holdout file SHA256 mismatch.\n"
        f"  expected: {HOLDOUT_SHA256}\n"
        f"  actual:   {digest}"
    )
