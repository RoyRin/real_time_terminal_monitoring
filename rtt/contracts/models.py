"""Pydantic v2 models for the RTT contracts layer."""

from __future__ import annotations

import enum

from pydantic import BaseModel, ConfigDict, field_validator


class Severity(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RuleSource(str, enum.Enum):
    NATIVE = "native"
    SIGMA = "sigma"
    SEQUENCE = "sequence"
    LLM = "llm"


class VerdictDecision(str, enum.Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    ALERT = "ALERT"


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: int = 1
    event_id: str
    ts: str

    @field_validator("schema_version")
    @classmethod
    def check_schema_version(cls, v: int) -> int:
        if v != 1:
            raise ValueError(f"schema_version: unsupported version {v!r}, expected 1")
        return v


class CommandEvent(Event):
    cmd: str
    session_id: str


class DiffEvent(Event):
    file_path: str
    diff_text: str
    cmd: str
    session_id: str


# Alias for backwards compat / test expectations
Command = CommandEvent
Diff = DiffEvent


class ExcludePattern(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    pattern: str
    schema_version: int = 1

    @field_validator("schema_version")
    @classmethod
    def check_schema_version(cls, v: int) -> int:
        if v != 1:
            raise ValueError(f"schema_version: unsupported version {v!r}, expected 1")
        return v


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    description: str
    pattern: str
    severity: Severity
    tags: list[str] = []
    mitre: list[str] = []
    exclude_patterns: list[str] = []
    schema_version: int = 1

    @field_validator("schema_version")
    @classmethod
    def check_schema_version(cls, v: int) -> int:
        if v != 1:
            raise ValueError(f"schema_version: unsupported version {v!r}, expected 1")
        return v


class SequenceRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    description: str
    sequence_patterns: list[str]
    window: int = 10
    severity: Severity
    tags: list[str] = []
    mitre: list[str] = []
    schema_version: int = 1

    @field_validator("schema_version")
    @classmethod
    def check_schema_version(cls, v: int) -> int:
        if v != 1:
            raise ValueError(f"schema_version: unsupported version {v!r}, expected 1")
        return v


class RuleSet(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    rules: list[Rule] = []
    sequence_rules: list[SequenceRule] = []
    schema_version: int = 1

    @field_validator("schema_version")
    @classmethod
    def check_schema_version(cls, v: int) -> int:
        if v != 1:
            raise ValueError(f"schema_version: unsupported version {v!r}, expected 1")
        return v


class Alert(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: int = 1
    ts: str
    rule_id: str
    rule_source: RuleSource
    description: str
    severity: Severity
    tags: list[str] = []
    mitre: list[str] = []
    command: str
    session_id: str | None = None
    sigma_level: str | None = None
    falsepositives: list[str] = []

    @field_validator("schema_version")
    @classmethod
    def check_schema_version(cls, v: int) -> int:
        if v != 1:
            raise ValueError(f"schema_version: unsupported version {v!r}, expected 1")
        return v

    @field_validator("ts")
    @classmethod
    def check_ts_canonical(cls, v: str) -> str:
        """Ensure ts is in canonical form: YYYY-MM-DDTHH:MM:SS.ffffffZ.

        Rejects any form with +00:00 suffix or double-Z to prevent the
        +00:00Z double-suffix bug.
        """
        if "+00:00" in v:
            raise ValueError(
                f"ts must not contain '+00:00'; use canonical form "
                f"'YYYY-MM-DDTHH:MM:SS.ffffffZ'. Got: {v!r}"
            )
        if not v.endswith("Z"):
            raise ValueError(
                f"ts must end with 'Z' (canonical UTC). Got: {v!r}"
            )
        return v


class Verdict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: int = 1
    decision: VerdictDecision
    reasoning: str
    confidence: float = 0.0

    @field_validator("schema_version")
    @classmethod
    def check_schema_version(cls, v: int) -> int:
        if v != 1:
            raise ValueError(f"schema_version: unsupported version {v!r}, expected 1")
        return v


class SinkRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: int = 1
    ts: str
    record_type: str
    data: dict

    @field_validator("schema_version")
    @classmethod
    def check_schema_version(cls, v: int) -> int:
        if v != 1:
            raise ValueError(f"schema_version: unsupported version {v!r}, expected 1")
        return v
