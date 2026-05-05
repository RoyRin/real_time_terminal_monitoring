"""Rule contracts.

Rules are the inputs to native RTT detection. ``rules/default_rules.yaml``
is a list of these. Validating at load time catches malformed regex,
missing severities, and empty tag lists before the rule silently never
fires (the ``re.error`` branches in ``rtt/evaluate.py`` swallow these
today).

Sigma rules have their own ad-hoc dataclass in ``rtt/sigma.py``; they are
deliberately NOT remodeled here because Sigma is an external standard and
this package only owns RTT-internal contracts. Sigma input is converted
to ``Alert`` at the producer's boundary.
"""

from __future__ import annotations

import re
from enum import Enum
from typing import Optional

from pydantic import ConfigDict, Field, field_validator, model_validator

from rtt.contracts.events import SCHEMA_VERSION, _ContractBase
from rtt.contracts.verdicts import Severity


class RuleType(str, Enum):
    SINGLE = "single"
    SEQUENCE = "sequence"


def _validate_regex(pattern: str) -> str:
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid regex: {pattern!r} ({exc})") from exc
    return pattern


class ExcludePattern(_ContractBase):
    """A false-positive override regex attached to a rule."""

    pattern: str

    @field_validator("pattern")
    @classmethod
    def _check(cls, v: str) -> str:
        return _validate_regex(v)


class Rule(_ContractBase):
    """Single-pattern detection rule.

    Field names match ``rules/default_rules.yaml`` so YAML records load
    directly via ``Rule.model_validate(record)``.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=True)

    schema_version: int = Field(default=SCHEMA_VERSION)
    id: str
    description: str
    pattern: str
    severity: Severity
    tags: list[str] = Field(min_length=1)
    mitre: list[str] = Field(default_factory=list)
    type: RuleType = RuleType.SINGLE
    exclude_patterns: list[str] = Field(default_factory=list)

    @field_validator("pattern")
    @classmethod
    def _check_pattern(cls, v: str) -> str:
        return _validate_regex(v)

    @field_validator("exclude_patterns")
    @classmethod
    def _check_excludes(cls, v: list[str]) -> list[str]:
        for p in v:
            _validate_regex(p)
        return v


class SequenceRule(_ContractBase):
    """A multi-step rule that fires when an ordered set of patterns appears
    in the recent command window for a session.

    Mirrors the sequence shape consumed by
    ``rtt/evaluate.py:evaluate_sequence_rule``.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=True)

    schema_version: int = Field(default=SCHEMA_VERSION)
    id: str
    description: str
    severity: Severity
    tags: list[str] = Field(min_length=1)
    mitre: list[str] = Field(default_factory=list)
    type: RuleType = RuleType.SEQUENCE
    sequence_patterns: list[str] = Field(min_length=2)
    window: int = Field(default=10, ge=2)

    @model_validator(mode="after")
    def _check_type(self) -> "SequenceRule":
        if self.type != RuleType.SEQUENCE.value and self.type != RuleType.SEQUENCE:
            raise ValueError("SequenceRule.type must be 'sequence'")
        return self

    @field_validator("sequence_patterns")
    @classmethod
    def _check_patterns(cls, v: list[str]) -> list[str]:
        for p in v:
            _validate_regex(p)
        return v


class RuleSet(_ContractBase):
    """Aggregate container for a loaded rules file."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: int = Field(default=SCHEMA_VERSION)
    rules: list[Rule] = Field(default_factory=list)
    sequence_rules: list[SequenceRule] = Field(default_factory=list)
    source_path: Optional[str] = None

    @classmethod
    def from_yaml_records(
        cls, records: list[dict], source_path: Optional[str] = None
    ) -> "RuleSet":
        """Split a flat YAML list into single + sequence buckets."""
        singles: list[Rule] = []
        sequences: list[SequenceRule] = []
        for r in records:
            if r.get("type") == RuleType.SEQUENCE.value:
                sequences.append(SequenceRule.model_validate(r))
            else:
                singles.append(Rule.model_validate(r))
        return cls(rules=singles, sequence_rules=sequences, source_path=source_path)
