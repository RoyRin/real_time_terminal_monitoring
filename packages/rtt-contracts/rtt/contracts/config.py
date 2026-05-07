"""RttPaths — single source of truth for all RTT filesystem paths."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, field_validator

PROJECT_ROOT: Path = Path(os.environ.get("RTT_PROJECT_ROOT", Path.cwd())).resolve()
SECRETS_DIR: Path = PROJECT_ROOT / "SECRETS"


class RttPaths(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: int = 1

    rtt_dir: Path
    rules_dir: Path
    sigma_dir: Path
    logs_dir: Path
    commands_log: Path
    alerts_log: Path
    sink_url: Optional[str] = None  # from RTT_SINK_URL env; None → use LocalFileSink
    ingress_kind: Literal["bash", "bpf"] = "bash"  # from RTT_INGRESS env

    @field_validator("schema_version")
    @classmethod
    def check_schema_version(cls, v: int) -> int:
        if v != 1:
            raise ValueError(f"schema_version: unsupported version {v!r}, expected 1")
        return v

    @classmethod
    def from_env(cls) -> "RttPaths":
        """Construct from env vars, falling back to HOME-derived defaults.

        HOME unset: falls back to /root if getuid()==0, else raises.
        Env var override (e.g. RTT_LOGS_DIR=/var/log/rtt) takes precedence.
        """
        home = os.environ.get("HOME")
        if not home:
            if os.getuid() == 0:
                home = "/root"
            else:
                raise ValueError(
                    "HOME is not set and current user is not root. "
                    "Set HOME or RTT_RULES_DIR/RTT_LOGS_DIR/RTT_SIGMA_DIR explicitly."
                )
        rtt_dir = Path(home) / ".rtt"

        rules_dir = Path(os.environ.get("RTT_RULES_DIR") or rtt_dir / "rules")
        sigma_dir = Path(os.environ.get("RTT_SIGMA_DIR") or rtt_dir / "sigma_rules")
        logs_dir = Path(os.environ.get("RTT_LOGS_DIR") or rtt_dir / "logs")

        sink_url: Optional[str] = os.environ.get("RTT_SINK_URL") or None
        ingress_raw = os.environ.get("RTT_INGRESS", "bash").strip().lower()
        ingress_kind: Literal["bash", "bpf"] = (
            "bpf" if ingress_raw == "bpf" else "bash"
        )

        return cls(
            rtt_dir=rtt_dir,
            rules_dir=rules_dir,
            sigma_dir=sigma_dir,
            logs_dir=logs_dir,
            commands_log=logs_dir / "commands.jsonl",
            alerts_log=logs_dir / "alerts.jsonl",
            sink_url=sink_url,
            ingress_kind=ingress_kind,
        )

    def export_env(self) -> dict[str, str]:
        """Export paths as env vars for the bash hook."""
        return {
            "RTT_DIR": str(self.rtt_dir),
            "RTT_RULES_DIR": str(self.rules_dir),
            "RTT_SIGMA_DIR": str(self.sigma_dir),
            "RTT_LOGS_DIR": str(self.logs_dir),
        }

    def container_path(self, name: str) -> Path:
        """Resolve a named path for container-vs-host translation.

        Named paths: 'rules', 'sigma', 'logs', 'commands', 'alerts', 'rtt'
        """
        mapping = {
            "rules": self.rules_dir,
            "sigma": self.sigma_dir,
            "logs": self.logs_dir,
            "commands": self.commands_log,
            "alerts": self.alerts_log,
            "rtt": self.rtt_dir,
        }
        if name not in mapping:
            raise KeyError(f"Unknown path name: {name!r}. Known: {list(mapping)}")
        return mapping[name]
