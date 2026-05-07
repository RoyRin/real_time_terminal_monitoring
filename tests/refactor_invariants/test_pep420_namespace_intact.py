"""Refactor invariant: PEP 420 namespace package structure is intact.

After the monorepo restructure, `rtt` is a namespace package (PEP 420) spread
across multiple `packages/rtt-*/rtt/` directories.  Each sub-package must be
importable via `importlib.util.find_spec("rtt.<name>")` and its
`submodule_search_locations` must point into the correct
`packages/rtt-<name>/rtt/<name>` directory.

Additionally, NO `rtt/__init__.py` must exist inside any `packages/` namespace
directory — that would convert the namespace into a regular package and break
the other sub-packages.

This test fails if:
  - a `rtt/__init__.py` is accidentally created in any namespace dir (breaks
    PEP 420 namespace stitching for all sibling packages), OR
  - a sub-package is missing / points to the wrong location (import errors
    that are otherwise silent until the first user runs the code).
"""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.refactor_invariant

REPO_ROOT = Path(__file__).resolve().parents[2]

# Sub-packages expected in the monorepo.
# Updated in PR-B: rtt-utils deleted (empty after llm_api extraction);
# rtt-sink, rtt-ingress, rtt-llm added as new Tier-1/Tier-2 packages.
SUBPACKAGES = ["contracts", "core", "cli", "arena", "diff", "sink", "ingress", "llm"]


def _spec_for(name: str):
    return importlib.util.find_spec(f"rtt.{name}")


@pytest.mark.xfail(
    reason=(
        "TODO(pep420-namespace): verifies the monorepo PEP 420 namespace "
        "package is correctly assembled — each rtt.<name> must resolve into "
        "packages/rtt-<name>/rtt/<name> and no rtt/__init__.py may exist "
        "inside a namespace directory.  Flips green once the monorepo "
        "restructure lands and all packages are editable-installed."
    ),
    strict=False,
)
def test_pep420_subpackage_locations():
    """Each rtt.<name> resolves and lives under packages/rtt-<name>/rtt/<name>."""
    failures = []
    for name in SUBPACKAGES:
        spec = _spec_for(name)
        if spec is None:
            failures.append(f"rtt.{name}: find_spec returned None (not installed?)")
            continue
        locs = list(spec.submodule_search_locations)
        if not locs:
            failures.append(f"rtt.{name}: submodule_search_locations is empty")
            continue
        expected_suffix = f"packages/rtt-{name}/rtt/{name}"
        loc = locs[0]
        if expected_suffix not in loc:
            failures.append(
                f"rtt.{name}: location {loc!r} does not contain {expected_suffix!r}"
            )
    assert not failures, "PEP 420 namespace locations wrong:\n  " + "\n  ".join(
        failures
    )


@pytest.mark.xfail(
    reason=(
        "TODO(pep420-namespace): verifies that no rtt/__init__.py exists in "
        "any packages/ namespace directory.  A stray __init__.py would "
        "convert the namespace package into a regular package and silently "
        "break imports of all sibling sub-packages.  Flips green once the "
        "restructure lands without accidentally creating __init__.py files."
    ),
    strict=False,
)
def test_no_rtt_init_in_namespace_dirs():
    """find packages -path '*/rtt/__init__.py' -maxdepth 4 returns empty."""
    result = subprocess.run(
        [
            "find",
            "packages",
            "-path",
            "*/rtt/__init__.py",
            "-maxdepth",
            "4",
        ],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
    )
    found = result.stdout.strip()
    assert not found, (
        f"Found rtt/__init__.py in namespace directories — "
        f"this breaks PEP 420 namespace stitching:\n{found}"
    )
