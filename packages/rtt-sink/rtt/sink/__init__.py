"""rtt.sink — sink abstraction layer for RTT.

Provides a unified interface for writing and reading RTT events (alerts,
commands, diffs) to either a local JSONL file store or an HTTP remote sink.

Ownership invariant (fcntl.flock):
  alerts.jsonl    — Python-write-only  (LocalFileSink.write_alert holds LOCK_EX)
  commands.jsonl  — bash-write-only    (bash hook appends; Python reads only)
  diffs.jsonl     — bash-write-only    (bash hook appends; Python reads only)

HTTP retry policy:
  3 attempts with exponential backoff (0.1s, 0.2s, 0.4s) on 5xx responses.
  After exhaustion the event is silently dropped and SINK_HTTP_DROPS incremented.
"""

from __future__ import annotations

import fcntl
import json
import time
from datetime import datetime
from typing import TYPE_CHECKING, Iterable, Literal, Optional, Protocol, runtime_checkable

import httpx
from pydantic import ValidationError

from rtt.contracts import Alert, CommandEvent, DiffEvent, RttPaths

if TYPE_CHECKING:
    pass

# ---------------------------------------------------------------------------
# Module-level counters (mutable globals; reset in tests via monkeypatch)
# ---------------------------------------------------------------------------

INVALID_ALERTS_REJECTED_ON_READ: int = 0
SINK_HTTP_DROPS: int = 0


# ---------------------------------------------------------------------------
# SinkClient Protocol
# ---------------------------------------------------------------------------


@runtime_checkable
class SinkClient(Protocol):
    """Protocol satisfied by both LocalFileSink and HttpSink."""

    def write_alert(self, alert: Alert) -> None: ...

    def write_command(self, event: CommandEvent) -> None: ...

    def write_diff(self, event: DiffEvent) -> None: ...

    def read_alerts(self, since: Optional[datetime] = None) -> Iterable[Alert]: ...

    def read_commands(
        self, session_id: Optional[str], limit: int
    ) -> Iterable[CommandEvent]: ...

    def read_diffs(
        self, session_id: Optional[str] = None, limit: int = 100
    ) -> Iterable[DiffEvent]: ...


# ---------------------------------------------------------------------------
# LocalFileSink
# ---------------------------------------------------------------------------


class LocalFileSink:
    """Reads/writes RTT events as JSONL files on the local filesystem.

    Write operations acquire an exclusive fcntl lock on the target file to
    ensure concurrent-writer safety.  Read operations are lock-free (reads of
    JSONL are safe without a lock as long as writers always append full lines).
    """

    def __init__(self, paths: RttPaths) -> None:
        self._paths = paths

    # ------------------------------------------------------------------
    # Path properties (use these outside rtt-sink to avoid hard-coded filenames)
    # ------------------------------------------------------------------

    @property
    def commands_path(self) -> Path:
        """Return the Path for commands_log (same as RttPaths.commands_log)."""
        return self._paths.commands_log

    @property
    def alerts_path(self) -> Path:
        """Return the Path for alerts_log (same as RttPaths.alerts_log)."""
        return self._paths.alerts_log

    @property
    def diffs_path(self) -> Path:
        """Return the Path for the diffs log file."""
        return self._paths.logs_dir / "diffs.jsonl"

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _append_jsonl(self, path_attr: str, json_line: str) -> None:
        """Append *json_line* (without newline) to a JSONL file under logs_dir.

        The target directory is created on demand.
        An exclusive flock is held for the duration of the write.
        """
        self._paths.logs_dir.mkdir(parents=True, exist_ok=True)
        target = getattr(self._paths, path_attr)
        with open(target, "a") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            try:
                fh.write(json_line + "\n")
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)

    def _iter_jsonl(self, path_attr: str) -> Iterable[dict]:
        """Yield parsed JSON objects from a JSONL file.

        Non-existent or empty files yield nothing.  Malformed lines are silently
        skipped (caller is responsible for incrementing any counter).
        """
        target = getattr(self._paths, path_attr)
        if not target.exists():
            return
        with open(target) as fh:
            for raw in fh:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    yield json.loads(raw)
                except json.JSONDecodeError:
                    # Yield sentinel so callers know a line was skipped
                    yield {}  # empty dict — callers must handle ValidationError

    # ------------------------------------------------------------------
    # Write API
    # ------------------------------------------------------------------

    def write_alert(self, alert: Alert) -> None:
        """Append *alert* as a JSONL line to alerts_log (exclusive lock)."""
        self._append_jsonl("alerts_log", alert.model_dump_json())

    def write_command(self, event: CommandEvent) -> None:
        """Append *event* as a JSONL line to commands_log (exclusive lock)."""
        self._append_jsonl("commands_log", event.model_dump_json())

    def write_diff(self, event: DiffEvent) -> None:
        """Append *event* as a JSONL line to diffs_log (exclusive lock).

        Note: diffs are written to logs_dir/diffs.jsonl (not a field on RttPaths).
        """
        self._paths.logs_dir.mkdir(parents=True, exist_ok=True)
        diffs_log = self._paths.logs_dir / "diffs.jsonl"
        with open(diffs_log, "a") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            try:
                fh.write(event.model_dump_json() + "\n")
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)

    # ------------------------------------------------------------------
    # Read API
    # ------------------------------------------------------------------

    def read_alerts(self, since: Optional[datetime] = None) -> Iterable[Alert]:
        """Yield validated Alert objects from alerts_log.

        Malformed lines (JSON or schema errors) are skipped; each skip
        increments the module-level INVALID_ALERTS_REJECTED_ON_READ counter.

        If *since* is provided, only alerts with ts >= since are yielded.
        An empty or non-existent file returns an empty iterator (no exception).
        """
        global INVALID_ALERTS_REJECTED_ON_READ
        target = self._paths.alerts_log
        if not target.exists():
            return
        with open(target) as fh:
            for raw in fh:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    obj = json.loads(raw)
                    alert = Alert.model_validate(obj)
                    if since is not None:
                        # ts is canonical: YYYY-MM-DDTHH:MM:SS.ffffffZ
                        alert_dt = datetime.strptime(alert.ts, "%Y-%m-%dT%H:%M:%S.%fZ")
                        if alert_dt < since:
                            continue
                    yield alert
                except (json.JSONDecodeError, ValidationError):
                    INVALID_ALERTS_REJECTED_ON_READ += 1
                    continue

    def read_commands(
        self,
        session_id: Optional[str] = None,
        limit: int = 100,
    ) -> Iterable[CommandEvent]:
        """Yield validated CommandEvent objects from commands_log.

        Malformed lines are skipped silently.  If *session_id* is provided
        only matching events are yielded.  At most *limit* events are returned.
        """
        target = self._paths.commands_log
        if not target.exists():
            return
        count = 0
        with open(target) as fh:
            for raw in fh:
                if count >= limit:
                    break
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    obj = json.loads(raw)
                    event = CommandEvent.model_validate(obj)
                    if session_id is not None and event.session_id != session_id:
                        continue
                    yield event
                    count += 1
                except (json.JSONDecodeError, ValidationError):
                    continue

    def read_diffs(
        self,
        session_id: Optional[str] = None,
        limit: int = 100,
    ) -> Iterable[DiffEvent]:
        """Yield validated DiffEvent objects from diffs.jsonl.

        Malformed lines are skipped silently.
        """
        diffs_log = self._paths.logs_dir / "diffs.jsonl"
        if not diffs_log.exists():
            return
        count = 0
        with open(diffs_log) as fh:
            for raw in fh:
                if count >= limit:
                    break
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    obj = json.loads(raw)
                    event = DiffEvent.model_validate(obj)
                    if session_id is not None and event.session_id != session_id:
                        continue
                    yield event
                    count += 1
                except (json.JSONDecodeError, ValidationError):
                    continue


# ---------------------------------------------------------------------------
# HttpSink
# ---------------------------------------------------------------------------


class HttpSink:
    """Forwards RTT events to a remote HTTP sink via JSON POST.

    Retry policy: up to 3 attempts on 5xx responses with exponential backoff
    (0.1 s, 0.2 s, 0.4 s).  After exhaustion the event is dropped and the
    module-level SINK_HTTP_DROPS counter is incremented.

    The *transport* parameter is provided for testing (httpx.MockTransport).
    """

    _RETRY_DELAYS = (0.1, 0.2, 0.4)

    def __init__(
        self,
        sink_url: str,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self._base_url = sink_url.rstrip("/")
        self._transport = transport

    def _client(self) -> httpx.Client:
        """Return an httpx.Client, optionally with a mock transport."""
        if self._transport is not None:
            return httpx.Client(transport=self._transport)
        return httpx.Client()

    def _post_with_retry(self, json_body: str) -> None:
        """POST *json_body* to /events with up to 3 retry attempts on 5xx."""
        global SINK_HTTP_DROPS
        url = f"{self._base_url}/events"
        for attempt, delay in enumerate(self._RETRY_DELAYS):
            try:
                with self._client() as client:
                    r = client.post(
                        url,
                        content=json_body,
                        headers={"Content-Type": "application/json"},
                        timeout=10.0,
                    )
                if r.status_code < 500:
                    return  # success (includes 4xx — those are not retried)
                # 5xx: retry after backoff (except on final attempt)
                if attempt < len(self._RETRY_DELAYS) - 1:
                    time.sleep(delay)
            except httpx.RequestError:
                if attempt < len(self._RETRY_DELAYS) - 1:
                    time.sleep(delay)
        SINK_HTTP_DROPS += 1

    def _get(self, params: dict) -> list[dict]:
        """GET /events with query params; return parsed JSON list."""
        url = f"{self._base_url}/events"
        try:
            with self._client() as client:
                r = client.get(url, params=params, timeout=10.0)
            r.raise_for_status()
            return r.json()  # type: ignore[no-any-return]  # httpx returns Any
        except (httpx.RequestError, httpx.HTTPStatusError):
            return []

    # ------------------------------------------------------------------
    # Write API
    # ------------------------------------------------------------------

    def write_alert(self, alert: Alert) -> None:
        """POST *alert* to /events."""
        self._post_with_retry(alert.model_dump_json())

    def write_command(self, event: CommandEvent) -> None:
        """POST *event* to /events."""
        self._post_with_retry(event.model_dump_json())

    def write_diff(self, event: DiffEvent) -> None:
        """POST *event* to /events."""
        self._post_with_retry(event.model_dump_json())

    # ------------------------------------------------------------------
    # Read API
    # ------------------------------------------------------------------

    def read_alerts(self, since: Optional[datetime] = None) -> Iterable[Alert]:
        """GET /events?type=alert&since=... and yield validated Alert objects."""
        params: dict = {"type": "alert"}
        if since is not None:
            params["since"] = since.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"
        for obj in self._get(params):
            try:
                yield Alert.model_validate(obj)
            except ValidationError:
                continue

    def read_commands(
        self,
        session_id: Optional[str] = None,
        limit: int = 100,
    ) -> Iterable[CommandEvent]:
        """GET /events?type=command&session_id=...&limit=... and yield CommandEvent objects."""
        params: dict = {"type": "command", "limit": limit}
        if session_id is not None:
            params["session_id"] = session_id
        for obj in self._get(params):
            try:
                yield CommandEvent.model_validate(obj)
            except ValidationError:
                continue

    def read_diffs(
        self,
        session_id: Optional[str] = None,
        limit: int = 100,
    ) -> Iterable[DiffEvent]:
        """GET /events?type=diff&session_id=...&limit=... and yield DiffEvent objects."""
        params: dict = {"type": "diff", "limit": limit}
        if session_id is not None:
            params["session_id"] = session_id
        for obj in self._get(params):
            try:
                yield DiffEvent.model_validate(obj)
            except ValidationError:
                continue


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


def build_sink(paths: RttPaths) -> SinkClient:
    """Return an appropriate SinkClient for the given RttPaths.

    If paths.sink_url is set (RTT_SINK_URL env), returns HttpSink.
    Otherwise returns LocalFileSink (default).
    """
    if paths.sink_url:
        return HttpSink(paths.sink_url)
    return LocalFileSink(paths)


# ---------------------------------------------------------------------------
# Public exports
# ---------------------------------------------------------------------------

__all__ = [
    "SinkClient",
    "LocalFileSink",
    "HttpSink",
    "build_sink",
    "INVALID_ALERTS_REJECTED_ON_READ",
    "SINK_HTTP_DROPS",
]
