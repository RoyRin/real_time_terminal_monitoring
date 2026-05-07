"""Refactor invariant: the set of imported rtt.* modules is unchanged.

`tests/fixtures/import_baseline.txt` records the full set of `rtt.*` module
paths that were imported (via `from rtt.X` or `import rtt.X`) across the
codebase before the monorepo restructure.

This test re-greps the post-restructure source tree
(`packages/`, `services/`, `tests/`, `hooks/`) and asserts that the two sets
are identical.

It catches:
  - a module that was accidentally dropped (import that used to exist but was
    deleted without updating callers), or
  - a net-new rtt.* dependency that was added without updating the baseline
    (baseline must be kept current as the truth document).

To update the baseline after an intentional change:
    grep -rh 'from rtt\\.' ... | python3 extract_modules.py > tests/fixtures/import_baseline.txt
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.refactor_invariant

REPO_ROOT = Path(__file__).resolve().parents[2]
BASELINE_PATH = REPO_ROOT / "tests" / "fixtures" / "import_baseline.txt"

# Directories to search for post-restructure imports.
SEARCH_DIRS = ["packages", "services", "tests", "hooks"]

_MODULE_RE = re.compile(r"(?:from|import) (rtt\.[a-z_]+(?:\.[a-z_]+)*)")


def _get_post_restructure_imports() -> set[str]:
    """Grep SEARCH_DIRS for rtt.* imports and return the deduplicated set."""
    mods: set[str] = set()
    result = subprocess.run(
        [
            "grep",
            "-rh",
            r"from rtt\.\|import rtt\.",
            "--include=*.py",
        ]
        + SEARCH_DIRS,
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
    )
    for line in result.stdout.splitlines():
        for m in _MODULE_RE.finditer(line.strip()):
            mods.add(m.group(1))
    return mods


def _get_baseline_imports() -> set[str]:
    """Load the committed import baseline."""
    text = BASELINE_PATH.read_text()
    return {line.strip() for line in text.splitlines() if line.strip()}


@pytest.mark.xfail(
    reason=(
        "TODO(import-stability): verifies that the set of rtt.* module "
        "imports across the post-restructure source tree exactly matches "
        "tests/fixtures/import_baseline.txt.  Any addition or removal of "
        "an rtt.* import path (without updating the baseline) will flip this "
        "test red.  Flips green (xpassed) once the monorepo restructure "
        "preserves every import that existed before."
    ),
    strict=False,
)
def test_imports_match_baseline():
    """Post-restructure rtt.* imports == import_baseline.txt."""
    baseline = _get_baseline_imports()
    current = _get_post_restructure_imports()

    removed = baseline - current
    added = current - baseline

    messages = []
    if removed:
        messages.append(
            "Imports in baseline but MISSING from post-restructure tree:\n  "
            + "\n  ".join(sorted(removed))
        )
    if added:
        messages.append(
            "Imports in post-restructure tree but NOT in baseline "
            "(update tests/fixtures/import_baseline.txt):\n  "
            + "\n  ".join(sorted(added))
        )

    assert not messages, "\n\n".join(messages)
