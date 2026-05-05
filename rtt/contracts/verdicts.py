"""Verdict contracts.

A Verdict is the output of any evaluator (native rule, sigma rule, sequence
rule, or LLM) about a specific event. It is the abstraction that lets
``evaluator-core`` be a library independent of any particular rule format.

Today only ALERT verdicts are persisted (as ``Alert`` records), but ALLOW
and DENY are reserved so a future agent that blocks commands has a place
to put its decision without inventing a new shape.
"""

from __future__ import annotations

from enum import Enum
from uuid import UUID

from pydantic import ConfigDict, Field

from rtt.contracts.events import SCHEMA_VERSION, _ContractBase


class VerdictDecision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    ALERT = "alert"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(_ContractBase):
    """An evaluator's decision about a single event."""

    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=True)

    schema_version: int = Field(default=SCHEMA_VERSION)
    event_id: UUID
    decision: VerdictDecision
    severity: Severity
    reason: str
