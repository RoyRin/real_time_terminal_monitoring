"""L1: pin known dead-code regions until they are removed.

These are static checks over the source tree — no I/O against the running
system. They catch the failure mode "someone refactors around the dead code
without removing it, leaving the rot in place."
"""

from __future__ import annotations

from pathlib import Path

import pytest

pytestmark = pytest.mark.l1

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_rtt_watchdog_either_invoked_or_removed():
    """Dead code: hooks/rtt_watchdog.sh.

    This is the strongest form of "dead code" assertion: search the entire
    repo (excluding .git, .pyc, the file itself, and any test/doc that
    explicitly cites this gap as a known issue) for any reference. If the
    only references are inside this test suite, the file has zero
    runtime callers.

    Currently FAILING (script exists, only references are rule-pattern
    matches in default_rules.yaml that *defend against* tampering with it,
    plus this test). The script can be safely deleted today.

    Marked xfail with strict=False so the green flip (someone wires it in
    or deletes it) surfaces visibly.
    """
    watchdog = REPO_ROOT / "hooks" / "rtt_watchdog.sh"
    if not watchdog.exists():
        pytest.skip("watchdog removed — gap closed")

    refs: list[Path] = []
    for path in REPO_ROOT.rglob("*"):
        if not path.is_file():
            continue
        if path == watchdog:
            continue
        # Skip generated/cached artifacts and the test suite itself.
        parts = set(path.parts)
        if {".git", "__pycache__", ".pytest_cache"} & parts:
            continue
        if "tests" in parts:
            continue
        if path.suffix in {".pyc"}:
            continue
        try:
            text = path.read_text(errors="ignore")
        except Exception:
            continue
        if "rtt_watchdog" not in text:
            continue
        # Filter out rules-yaml mentions that are tampering DEFENSES, not
        # invocations — they pattern-match on the watchdog name to detect
        # someone trying to kill it.
        if path.name == "default_rules.yaml":
            continue
        refs.append(path)

    pytest.xfail(
        f"hooks/rtt_watchdog.sh has zero non-defensive callers "
        f"(found {len(refs)} hits: {[str(p.relative_to(REPO_ROOT)) for p in refs]}). "
        "Flips green by either removing the file or wiring it into the "
        "install / hook path."
    ) if not refs else None


@pytest.mark.xfail(
    reason=(
        "Dead code: web/app.py:_evaluate_diff (lines ~207-311) is annotated "
        "as bypassed at line 188 ('Diff evaluation is handled by /api/eval-diff'). "
        "Flips green when the dead method is removed or re-wired."
    ),
    strict=False,
)
def test_evaluator_diff_dead_method_removed():
    src = (REPO_ROOT / "web" / "app.py").read_text()
    # The marker that signals the dead path: function defined but the comment
    # at line ~188 explicitly says we don't auto-evaluate.
    has_method = "async def _evaluate_diff" in src
    has_dead_comment = (
        "Diff evaluation is handled by /api/eval-diff" in src
        and "Don't auto-evaluate here" in src
    )
    assert not (has_method and has_dead_comment), (
        "_evaluate_diff exists but its only callsite is commented out. "
        "Either delete the method or restore the call."
    )
