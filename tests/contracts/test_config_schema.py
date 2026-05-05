"""``RttPaths`` is the single source of truth for the six hardcoded
``RTT_DIR`` constants documented in the audit. Defaults and env-driven
construction must agree."""

from __future__ import annotations

from pathlib import Path

import pytest

from rtt.contracts import RttPaths
from rtt.contracts.config import (
    ENV_RTT_DIFFS_DIR,
    ENV_RTT_DIR,
    ENV_RTT_LOG_DIR,
    ENV_RTT_RULES_DIR,
    ENV_RTT_SIGMA_DIR,
)


def test_defaults_match_legacy_layout() -> None:
    p = RttPaths.defaults()
    assert p.rtt_dir == (Path.home() / ".rtt").resolve()
    assert p.logs_dir == p.rtt_dir / "logs"
    assert p.rules_dir == p.rtt_dir / "rules"
    assert p.sigma_dir == p.rtt_dir / "sigma_rules"
    assert p.diffs_dir == p.rtt_dir / "diffs"
    assert p.commands_log == p.logs_dir / "commands.jsonl"
    assert p.alerts_log == p.logs_dir / "alerts.jsonl"
    assert p.diffs_log == p.logs_dir / "diffs.jsonl"


def test_from_env_matches_defaults_when_unset() -> None:
    a = RttPaths.defaults()
    b = RttPaths.from_env(env={})
    assert a.model_dump() == b.model_dump()


def test_from_env_overrides_root(tmp_path: Path) -> None:
    p = RttPaths.from_env(env={ENV_RTT_DIR: str(tmp_path)})
    assert p.rtt_dir == tmp_path.resolve()
    assert p.logs_dir == tmp_path.resolve() / "logs"


def test_from_env_overrides_individual_subdirs(tmp_path: Path) -> None:
    rules = tmp_path / "shared-rules"
    logs = tmp_path / "tenant-logs"
    p = RttPaths.from_env(
        env={
            ENV_RTT_DIR: str(tmp_path),
            ENV_RTT_RULES_DIR: str(rules),
            ENV_RTT_LOG_DIR: str(logs),
        }
    )
    assert p.rules_dir == rules.resolve()
    assert p.logs_dir == logs.resolve()
    # Unset subdirs still derive from RTT_DIR.
    assert p.sigma_dir == tmp_path.resolve() / "sigma_rules"
    assert p.diffs_dir == tmp_path.resolve() / "diffs"


def test_relative_paths_rejected() -> None:
    with pytest.raises(Exception):
        RttPaths(
            rtt_dir=Path("rel"),
            logs_dir=Path("rel/logs"),
            rules_dir=Path("rel/rules"),
            sigma_dir=Path("rel/sigma"),
            diffs_dir=Path("rel/diffs"),
        )


def test_all_env_vars_addressable() -> None:
    """Smoke: every documented env var resolves through from_env."""
    overrides = {
        ENV_RTT_DIR: "/tmp/rtt",
        ENV_RTT_LOG_DIR: "/tmp/rtt-logs",
        ENV_RTT_RULES_DIR: "/tmp/rtt-rules",
        ENV_RTT_SIGMA_DIR: "/tmp/rtt-sigma",
        ENV_RTT_DIFFS_DIR: "/tmp/rtt-diffs",
    }
    p = RttPaths.from_env(env=overrides)
    for v in overrides.values():
        assert Path(v).resolve() in {p.rtt_dir, p.logs_dir, p.rules_dir, p.sigma_dir, p.diffs_dir}
