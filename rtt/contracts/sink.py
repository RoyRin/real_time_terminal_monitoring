"""Sink record envelope.

The future ``rtt-sink`` HTTP service will accept signed, append-only
records that carry an ``Event``, an ``Alert``, or any other contract
type as the payload. Today this type is unused at runtime; it exists so
the sink service can be implemented in a follow-up PR without inventing
a new envelope shape.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal, Optional, Union
from uuid import UUID, uuid4

from pydantic import ConfigDict, Field, field_serializer, field_validator

from rtt.contracts.alerts import Alert
from rtt.contracts.events import (
    SCHEMA_VERSION,
    CommandEvent,
    DiffEvent,
    _ContractBase,
    serialize_utc,
)

SinkPayload = Annotated[
    Union[CommandEvent, DiffEvent, Alert],
    Field(discriminator="kind"),
]


class SinkRecord(_ContractBase):
    """A signed, append-only envelope around a contract payload.

    The envelope carries a producer identity and signature so the sink can
    refuse forged records. Signature verification is not the contract's
    job — the contract just guarantees the bytes are well-formed.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: int = Field(default=SCHEMA_VERSION)
    record_id: UUID = Field(default_factory=uuid4)
    received_at: datetime
    producer: str
    signature: Optional[str] = None
    # Discriminate by the payload's own ``kind`` field. ``Alert`` has no
    # kind today (it is always an alert), so we attach one virtually below.
    payload_kind: Literal["command", "diff", "alert"]
    payload: dict[str, Any]

    @field_validator("received_at", mode="before")
    @classmethod
    def _parse_received(cls, value: object) -> object:
        if isinstance(value, str):
            s = value
            if s.endswith("+00:00Z"):
                s = s[:-1]
            elif s.endswith("Z"):
                s = s[:-1] + "+00:00"
            return datetime.fromisoformat(s)
        return value

    @field_serializer("received_at")
    def _serialize_received(self, value: datetime) -> str:
        return serialize_utc(value)
