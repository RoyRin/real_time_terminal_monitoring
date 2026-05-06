"""Top-level pytest configuration for the RTT test harness.

Layer gating mirrors the convention from services/CLAUDE.md adapted to RTT:

  - L0 + L1 always run.
  - L2 (dashboard) requires RUN_DOCKER=1.
  - L3 (real-shell e2e) requires RUN_E2E=1.

This file also exposes the `repo_root`, `rules_dir`, `sigma_dir` fixtures that
every layer uses, plus a `hermetic_rtt_env` fixture that builds a clean
~/.rtt-equivalent under tmp_path so no test ever touches the host's ~/.rtt.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


def pytest_configure(config: pytest.Config) -> None:
    # Make `rtt` importable without installing the package in editable mode.
    sys.path.insert(0, str(REPO_ROOT))


def pytest_collection_modifyitems(
    config: pytest.Config, items: list[pytest.Item]
) -> None:
    """Skip layered tests whose gate env var is not set.

    Defaults: L0+L1 only. L2 needs RUN_DOCKER=1. L3 needs RUN_E2E=1.
    A user can also set RUN_ALL=1 to enable everything.
    """
    run_all = os.environ.get("RUN_ALL") == "1"
    run_docker = run_all or os.environ.get("RUN_DOCKER") == "1"
    run_e2e = run_all or os.environ.get("RUN_E2E") == "1"

    skip_l2 = pytest.mark.skip(reason="L2 dashboard tests require RUN_DOCKER=1")
    skip_l3 = pytest.mark.skip(reason="L3 e2e tests require RUN_E2E=1")

    for item in items:
        if "l2" in item.keywords and not run_docker:
            item.add_marker(skip_l2)
        if "l3" in item.keywords and not run_e2e:
            item.add_marker(skip_l3)


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def rules_dir(repo_root: Path) -> Path:
    return repo_root / "rules"


@pytest.fixture(scope="session")
def sigma_dir(repo_root: Path) -> Path:
    return repo_root / "sigma_rules"


@pytest.fixture(scope="session")
def dataset_path(repo_root: Path) -> Path:
    return repo_root / "dataset" / "labeled_commands.jsonl"


@pytest.fixture
def hermetic_rtt_env(
    tmp_path: Path,
    rules_dir: Path,
    sigma_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Path:
    """Build a tmp_path-rooted ~/.rtt skeleton and point evaluate.py at it via env.

    Guarantees:
      - No write to the host's ~/.rtt.
      - Rules/sigma rules are the repo-canonical sets, copied so a test mutation
        can't pollute the source tree.
      - LOGS_DIR is writable + isolated per test.
    """
    fake_rtt = tmp_path / "rtt_home"
    (fake_rtt / "logs").mkdir(parents=True)
    (fake_rtt / "rules").mkdir(parents=True)
    (fake_rtt / "sigma_rules").mkdir(parents=True)

    for f in rules_dir.glob("*.yaml"):
        shutil.copy(f, fake_rtt / "rules" / f.name)
    if sigma_dir.exists():
        shutil.copytree(sigma_dir, fake_rtt / "sigma_rules", dirs_exist_ok=True)

    monkeypatch.setenv("RTT_RULES_DIR", str(fake_rtt / "rules"))
    monkeypatch.setenv("RTT_SIGMA_DIR", str(fake_rtt / "sigma_rules"))
    monkeypatch.setenv("RTT_LOGS_DIR", str(fake_rtt / "logs"))
    return fake_rtt
