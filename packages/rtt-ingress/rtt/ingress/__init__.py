"""rtt.ingress — ingress abstraction layer for RTT.

Provides the IngressClient protocol and implementations for reading RTT events
from the bash hook's JSONL files (BashHookIngress) or a BPF ring buffer
(BpfRingbufIngress).

Invalid lines (bad JSON or schema violations) are skipped and the module-level
INVALID_INGRESS_EVENTS_REJECTED counter is incremented.
"""

from __future__ import annotations

import json
import os
import subprocess
from typing import AsyncIterator, Optional, Protocol, Union, runtime_checkable

from pydantic import ValidationError

from rtt.contracts import CommandEvent, DiffEvent, RttPaths

# ---------------------------------------------------------------------------
# Module-level counter (mutable global; reset in tests via monkeypatch)
# ---------------------------------------------------------------------------

INVALID_INGRESS_EVENTS_REJECTED: int = 0


# ---------------------------------------------------------------------------
# IngressClient Protocol
# ---------------------------------------------------------------------------


@runtime_checkable
class IngressClient(Protocol):
    """Protocol satisfied by BashHookIngress and BpfRingbufIngress."""

    def stream_events(self) -> AsyncIterator[Union[CommandEvent, DiffEvent]]: ...

    def is_alive(self) -> bool: ...


# ---------------------------------------------------------------------------
# BashHookIngress
# ---------------------------------------------------------------------------


class BashHookIngress:
    """Reads RTT events from the local JSONL files written by hooks/rtt_hook.sh.

    Performs a one-shot read of commands.jsonl then diffs.jsonl.  Lines that
    fail JSON parsing or Pydantic validation are skipped; each such skip
    increments INVALID_INGRESS_EVENTS_REJECTED.
    """

    def __init__(self, paths: RttPaths) -> None:
        self._paths = paths

    async def stream_events(self) -> AsyncIterator[Union[CommandEvent, DiffEvent]]:
        """Yield validated CommandEvent / DiffEvent objects from JSONL files.

        Reads commands_log first, then logs_dir/diffs.jsonl.  Missing files
        are silently skipped.
        """
        global INVALID_INGRESS_EVENTS_REJECTED

        # --- commands.jsonl ---
        commands_log = self._paths.commands_log
        if commands_log.exists():
            for raw in commands_log.read_text().splitlines():
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    obj = json.loads(raw)
                    yield CommandEvent.model_validate(obj)
                except (json.JSONDecodeError, ValidationError):
                    INVALID_INGRESS_EVENTS_REJECTED += 1

        # --- diffs.jsonl ---
        diffs_log = self._paths.logs_dir / "diffs.jsonl"
        if diffs_log.exists():
            for raw in diffs_log.read_text().splitlines():
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    obj = json.loads(raw)
                    yield DiffEvent.model_validate(obj)
                except (json.JSONDecodeError, ValidationError):
                    INVALID_INGRESS_EVENTS_REJECTED += 1

    def is_alive(self) -> bool:
        """Return True if the commands_log file exists."""
        return self._paths.commands_log.exists()


# ---------------------------------------------------------------------------
# BpfRingbufIngress
# ---------------------------------------------------------------------------


class BpfRingbufIngress:
    """Reads RTT events from the rtt-bpf-agent subprocess.

    The agent writes CommandEvent JSON lines to stdout. This class starts
    the agent as a subprocess, reads lines, validates them as CommandEvent,
    and yields them.
    """

    def __init__(self, agent_path: Optional[str] = None) -> None:
        self._agent_path = (
            agent_path
            or os.environ.get("RTT_BPF_AGENT_PATH")
            or "/opt/rtt/rtt-bpf-agent"
        )
        self._proc: Optional[subprocess.Popen] = None  # type: ignore[type-arg]

    async def stream_events(self) -> AsyncIterator[CommandEvent]:
        """Start rtt-bpf-agent subprocess, read JSON lines, yield CommandEvent objects.

        Lines failing JSON or Pydantic validation are skipped with counter increment.
        """
        global INVALID_INGRESS_EVENTS_REJECTED
        import asyncio

        loop = asyncio.get_event_loop()
        self._proc = subprocess.Popen(
            [self._agent_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )

        while True:
            line = await loop.run_in_executor(None, self._proc.stdout.readline)
            if not line:  # EOF
                break
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                event = CommandEvent.model_validate(obj)
                yield event
            except Exception:
                INVALID_INGRESS_EVENTS_REJECTED += 1

    def is_alive(self) -> bool:
        """Return True if the agent subprocess is running."""
        return self._proc is not None and self._proc.poll() is None

    def stop(self) -> None:
        """Terminate the agent subprocess gracefully."""
        if self._proc is not None and self._proc.poll() is None:
            self._proc.terminate()
            self._proc.wait()


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


def build_ingress(paths: RttPaths) -> IngressClient:
    """Return an appropriate IngressClient for the given RttPaths.

    If paths.ingress_kind is 'bpf', returns BpfRingbufIngress.
    Otherwise returns BashHookIngress (default).
    """
    if paths.ingress_kind == "bpf":
        return BpfRingbufIngress()
    return BashHookIngress(paths)


# ---------------------------------------------------------------------------
# Public exports
# ---------------------------------------------------------------------------

__all__ = [
    "IngressClient",
    "BashHookIngress",
    "BpfRingbufIngress",
    "build_ingress",
    "INVALID_INGRESS_EVENTS_REJECTED",
]
