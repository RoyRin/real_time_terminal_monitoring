"""L1: install.sh sanity.

Captured xfail: install.sh chmods nonexistent `bin/` paths. The repo has
no `bin/` directory — scripts live under `rtt/cli/`. A fresh install
fails closed at step 3.
"""

from __future__ import annotations

from pathlib import Path

import pytest

pytestmark = pytest.mark.l1

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.xfail(
    reason=(
        "Bug: install.sh references `bin/rtt_evaluate.py` etc. but the repo "
        "has no `bin/` directory after the rtt/cli refactor. Fresh install "
        "fails closed under `set -e`. Flips green when install.sh is updated "
        "to chmod the actual `rtt/cli/*.py` paths or removed in favour of "
        "`pip install -e .` setting up the entry-point scripts in pyproject."
    ),
    strict=False,
)
def test_install_sh_targets_exist():
    install = (REPO_ROOT / "install.sh").read_text()
    # Extract chmod targets — be lax about quoting.
    assert "${SCRIPT_DIR}/bin/" in install or "$SCRIPT_DIR/bin/" in install
    bin_dir = REPO_ROOT / "bin"
    assert bin_dir.exists() and bin_dir.is_dir(), (
        "install.sh chmods files under bin/ but bin/ does not exist."
    )


def test_install_sh_does_not_silently_succeed_on_typos():
    """Lighter check: install.sh uses `set -e`, so a chmod failure must abort."""
    install = (REPO_ROOT / "install.sh").read_text()
    assert "set -e" in install or "set -euo pipefail" in install, (
        "install.sh must set -e so missing files fail loudly, not silently."
    )
