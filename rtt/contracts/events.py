"""Event contracts.

Events are the raw, ground-truth records produced at the boundary of the
system: a command was executed, a file was edited. Everything downstream
(rules, alerts, dashboards, replay) consumes events. Events are immutable.

The canonical timestamp form on the wire is RFC 3339 with a literal ``Z``
suffix and microsecond precision. We round-trip through ``datetime`` so
producers cannot drift (e.g. emitting ``...+00:00Z``, the bug currently
present at the native/sigma boundary in ``rtt/evaluate.py`` vs ``rtt/sigma.py``).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Literal, Union
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator

SCHEMA_VERSION: int = 1


def serialize_utc(value: datetime) -> str:
    """Canonical wire form for UTC timestamps used across all RTT contracts.

    Always yields ``YYYY-MM-DDTHH:MM:SS[.ffffff]Z`` — never ``+00:00`` and
    never the broken double-suffix ``+00:00Z``.
    """
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    else:
        value = value.astimezone(timezone.utc)
    # isoformat() gives "...+00:00"; strip the tz offset and append the Z.
    return value.isoformat().replace("+00:00", "") + "Z"


class _ContractBase(BaseModel):
    """Shared config for every contract model in this package."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        populate_by_name=True,
        str_strip_whitespace=False,
    )


class BaseEvent(_ContractBase):
    """Fields common to every event subtype.

    A stable ``event_id`` lets downstream verdicts/alerts reference the
    exact event they were derived from, even after a sink replays history.
    """

    schema_version: int = Field(default=SCHEMA_VERSION)
    event_id: UUID = Field(default_factory=uuid4)
    ts: datetime
    session_id: str
    user: str
    cwd: str

    @field_validator("ts", mode="before")
    @classmethod
    def _parse_ts(cls, value: object) -> object:
        """Tolerate the legacy wire forms while we still ingest from disk.

        Accepts:
        - ``datetime`` objects (passes through)
        - ``...Z`` (canonical)
        - ``...+00:00`` (sigma producer today)
        - ``...+00:00Z`` (broken double-suffix; we normalize so the round
          trip is safe — but the alert-level test asserts producers stay
          consistent so this validator does not hide producer drift forever)
        """
        if isinstance(value, datetime):
            return value
        if isinstance(value, str):
            s = value
            if s.endswith("+00:00Z"):
                s = s[:-1]  # drop trailing Z, leave +00:00
            elif s.endswith("Z"):
                s = s[:-1] + "+00:00"
            return datetime.fromisoformat(s)
        return value

    @field_serializer("ts")
    def _serialize_ts(self, value: datetime) -> str:
        return serialize_utc(value)


class CommandEvent(BaseEvent):
    """A shell command observed by the hook.

    Matches the on-disk ``commands.jsonl`` shape produced by
    ``hooks/rtt_hook.sh:48-60`` plus the ``event_id`` and
    ``schema_version`` we add at ingest.
    """

    kind: Literal["command"] = "command"
    tty: str
    cmd: str


class DiffEvent(BaseEvent):
    """A file edit observed by the hook's diff capture path.

    Matches ``hooks/rtt_hook.sh:140-207``. ``diff_summary`` is filled in
    asynchronously by the LLM eval path, so it is optional on ingest.
    """

    kind: Literal["diff"] = "diff"
    cmd: str
    file_path: str
    diff_lines_added: int = Field(ge=0)
    diff_lines_removed: int = Field(ge=0)
    diff_text: str
    diff_summary: str | None = None


# Discriminated union so consumers can parse a heterogeneous stream.
Event = Annotated[Union[CommandEvent, DiffEvent], Field(discriminator="kind")]
