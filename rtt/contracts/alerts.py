"""Alert contract.

An Alert is a Verdict whose decision is ``ALERT``, enriched with the
identity of the rule that fired and links back to the event. This is the
shape persisted to ``alerts.jsonl`` and pushed over the dashboard's
``/ws/events`` channel as ``{type: "alert", data: ...}``.

Today there are two producers (``rtt/evaluate.py`` for native rules,
``rtt/sigma.py`` for Sigma rules) and they disagree about the timestamp
wire form: native emits ``...Z``, Sigma emits ``...+00:00Z``. The
``test_alert_schema`` regression sentinel is xfail today and becomes a
hard test the moment the producers agree.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional
from uuid import UUID

from pydantic import ConfigDict, Field, field_serializer, field_validator

from rtt.contracts.events import SCHEMA_VERSION, _ContractBase, serialize_utc
from rtt.contracts.verdicts import Severity, VerdictDecision


class RuleSource(str, Enum):
    NATIVE = "native"
    SIGMA = "sigma"
    SEQUENCE = "sequence"
    LLM = "llm"


class Alert(_ContractBase):
    """A persisted alert.

    Field names match what the existing producers write so that
    ``Alert.model_validate(existing_dict)`` succeeds at the boundary in
    ``rtt/evaluate.py:log_alerts`` without changing the on-disk schema.
    The canonical timestamp is enforced by ``serialize_utc`` so that any
    new producer that goes through this contract cannot drift.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=True)

    schema_version: int = Field(default=SCHEMA_VERSION)
    # Verdict slice ----------------------------------------------------------
    decision: VerdictDecision = Field(default=VerdictDecision.ALERT)
    severity: Severity
    # Provenance -------------------------------------------------------------
    rule_id: str
    rule_source: RuleSource
    description: str
    tags: list[str] = Field(default_factory=list)
    mitre: list[str] = Field(default_factory=list)
    # Event reference --------------------------------------------------------
    # ``event_id`` is the strong link; the de-normalized ``command`` /
    # ``session_id`` fields are kept because today's writers do not yet have
    # event_ids and the dashboard reads alerts standalone.
    event_id: Optional[UUID] = None
    command: str
    session_id: Optional[str] = None
    ts: datetime
    # Sigma-only optional fields the existing producer attaches; tolerated
    # so today's records validate without surgery on rtt/sigma.py.
    sigma_level: Optional[str] = None
    falsepositives: list[str] = Field(default_factory=list)

    @field_validator("ts", mode="before")
    @classmethod
    def _parse_ts(cls, value: object) -> object:
        if isinstance(value, datetime):
            return value
        if isinstance(value, str):
            s = value
            if s.endswith("+00:00Z"):
                # The known producer-drift bug. Normalize so reads succeed,
                # but the dedicated drift test asserts the producers agree.
                s = s[:-1]
            elif s.endswith("Z"):
                s = s[:-1] + "+00:00"
            return datetime.fromisoformat(s)
        return value

    @field_serializer("ts")
    def _serialize_ts(self, value: datetime) -> str:
        return serialize_utc(value)
