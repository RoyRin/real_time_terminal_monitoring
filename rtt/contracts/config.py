"""Path / env configuration contract.

Replaces the six hardcoded ``RTT_DIR`` constants documented in the audit:

- ``rtt/evaluate.py:25``
- ``rtt/diff/eval.py:22``
- ``web/app.py:35``
- ``rtt/arena/pipeline.py:37``
- ``rtt/cli/benchmark.py``
- ``rtt/cli/dataset.py``
- ``hooks/rtt_hook.sh:15`` (shell side; this Python contract is the
  authority and the hook should be updated to read the same env vars)

This file is the single source of truth for "where does RTT keep its
state" and "what env vars override that". Construct ``RttPaths()`` once
at process start; pass it down. Do not call ``os.path.expanduser`` in
service code.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from pydantic import ConfigDict, Field, model_validator

from rtt.contracts.events import SCHEMA_VERSION, _ContractBase

# Env var names. Centralized so a future ``rtt-config`` skill can grep for
# them in one place.
ENV_RTT_DIR = "RTT_DIR"
ENV_RTT_LOG_DIR = "RTT_LOG_DIR"
ENV_RTT_RULES_DIR = "RTT_RULES_DIR"
ENV_RTT_SIGMA_DIR = "RTT_SIGMA_DIR"
ENV_RTT_DIFFS_DIR = "RTT_DIFFS_DIR"


class RttPaths(_ContractBase):
    """Resolved filesystem layout for an RTT install.

    All fields are absolute ``Path`` objects. Construct via :meth:`from_env`
    in production code; pass an explicit ``rtt_dir`` in tests.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, arbitrary_types_allowed=True)

    schema_version: int = Field(default=SCHEMA_VERSION)
    rtt_dir: Path
    logs_dir: Path
    rules_dir: Path
    sigma_dir: Path
    diffs_dir: Path

    @property
    def commands_log(self) -> Path:
        return self.logs_dir / "commands.jsonl"

    @property
    def alerts_log(self) -> Path:
        return self.logs_dir / "alerts.jsonl"

    @property
    def diffs_log(self) -> Path:
        return self.logs_dir / "diffs.jsonl"

    @property
    def diffs_staging(self) -> Path:
        return self.diffs_dir / "staging"

    @model_validator(mode="after")
    def _absolutize(self) -> "RttPaths":
        # Frozen=True means we can't mutate; rebuild via __dict__ trick is
        # ugly. Instead validate that all paths are absolute — callers use
        # the constructors below, which absolutize for them.
        for name in ("rtt_dir", "logs_dir", "rules_dir", "sigma_dir", "diffs_dir"):
            p = getattr(self, name)
            if not p.is_absolute():
                raise ValueError(f"{name} must be absolute, got {p}")
        return self

    @classmethod
    def defaults(cls, rtt_dir: Optional[Path] = None) -> "RttPaths":
        """Construct with the standard ``~/.rtt`` layout."""
        base = (rtt_dir or Path.home() / ".rtt").expanduser().resolve()
        return cls(
            rtt_dir=base,
            logs_dir=base / "logs",
            rules_dir=base / "rules",
            sigma_dir=base / "sigma_rules",
            diffs_dir=base / "diffs",
        )

    @classmethod
    def from_env(cls, env: Optional[dict] = None) -> "RttPaths":
        """Construct from environment, falling back to defaults.

        ``RTT_DIR`` is the root override. Individual subdirs can be
        overridden independently (e.g. for a multi-tenant install where
        rules are read-only and shared but logs are per-tenant).
        """
        e = env if env is not None else os.environ
        base = Path(e.get(ENV_RTT_DIR, str(Path.home() / ".rtt"))).expanduser().resolve()

        def _sub(var: str, default: Path) -> Path:
            v = e.get(var)
            return Path(v).expanduser().resolve() if v else default

        return cls(
            rtt_dir=base,
            logs_dir=_sub(ENV_RTT_LOG_DIR, base / "logs"),
            rules_dir=_sub(ENV_RTT_RULES_DIR, base / "rules"),
            sigma_dir=_sub(ENV_RTT_SIGMA_DIR, base / "sigma_rules"),
            diffs_dir=_sub(ENV_RTT_DIFFS_DIR, base / "diffs"),
        )
