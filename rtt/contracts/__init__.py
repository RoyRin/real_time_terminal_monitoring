"""RTT contracts package — typed boundary between every RTT service.

This package is the source of truth for the data shapes that flow between
the hook, evaluator-core, rtt-agent, rtt-sink, rtt-dashboard, rtt-cli, and
rtt-arena. If you are adding a new producer or consumer of any of these
shapes, validate against these models. See ``CLAUDE.md`` in this directory
for the versioning and drift-test conventions.
"""

from rtt.contracts.events import (
    SCHEMA_VERSION,
    BaseEvent,
    CommandEvent,
    DiffEvent,
    Event,
    serialize_utc,
)
from rtt.contracts.verdicts import Severity, Verdict, VerdictDecision
from rtt.contracts.alerts import Alert, RuleSource
from rtt.contracts.rules import (
    ExcludePattern,
    Rule,
    RuleSet,
    RuleType,
    SequenceRule,
)
from rtt.contracts.sink import SinkRecord
from rtt.contracts.config import RttPaths

__all__ = [
    "SCHEMA_VERSION",
    "BaseEvent",
    "CommandEvent",
    "DiffEvent",
    "Event",
    "serialize_utc",
    "Severity",
    "Verdict",
    "VerdictDecision",
    "Alert",
    "RuleSource",
    "ExcludePattern",
    "Rule",
    "RuleSet",
    "RuleType",
    "SequenceRule",
    "SinkRecord",
    "RttPaths",
]
