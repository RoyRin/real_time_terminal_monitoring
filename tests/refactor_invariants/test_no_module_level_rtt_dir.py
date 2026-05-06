"""Refactor invariant: no module-level RTT_DIR / os.path.expanduser('~/.rtt').

Today there are 8+ sites in `rtt/` that hard-code:
    RTT_DIR = os.path.expanduser("~/.rtt")
plus a handful of derived constants (`RULES_DIR`, `LOGS_DIR`, ...).

This is what makes the package un-hermetic-by-default. Every test layer in
this harness has to fight it. The contracts+evaluator-core refactor must
move all of these into a single `RttPaths` value object exported from
`rtt.contracts.config`, with constructors that read env vars first.

This test fails today (intentionally) and flips green when the refactor lands.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.refactor_invariant

REPO_ROOT = Path(__file__).resolve().parents[2]
RTT_PKG = REPO_ROOT / "rtt"

# Regexen for the smell. Matched against source text.
SMELLS = [
    re.compile(r'os\.path\.expanduser\(\s*["\']~\/\.rtt["\']\s*\)'),
    re.compile(r'^\s*RTT_DIR\s*='),
    re.compile(r'^\s*RULES_DIR\s*='),
    re.compile(r'^\s*LOGS_DIR\s*='),
]

# Files we ALLOW to keep the literals (the contracts package will own them).
ALLOWED = {
    "rtt/contracts/config.py",
    "rtt/contracts/__init__.py",
}


def _scan() -> list[tuple[str, int, str]]:
    hits = []
    for path in RTT_PKG.rglob("*.py"):
        rel = path.relative_to(REPO_ROOT).as_posix()
        if rel in ALLOWED:
            continue
        try:
            text = path.read_text()
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            for pat in SMELLS:
                if pat.search(line):
                    hits.append((rel, i, line.strip()))
                    break
    return hits


@pytest.mark.xfail(
    reason=(
        "TODO(keystone-refactor): every module that needs paths should "
        "import `RttPaths` from `rtt.contracts.config` and resolve via "
        "`RttPaths.from_env()`. Currently 8 sites hard-code "
        "`os.path.expanduser('~/.rtt')`. Flips green when the refactor "
        "extracts RttPaths and migrates all callers."
    ),
    strict=False,
)
def test_no_path_globals_outside_contracts():
    hits = _scan()
    assert not hits, (
        f"Found {len(hits)} module-level path globals in rtt/:\n  "
        + "\n  ".join(f"{rel}:{ln}: {snippet}" for rel, ln, snippet in hits)
    )
