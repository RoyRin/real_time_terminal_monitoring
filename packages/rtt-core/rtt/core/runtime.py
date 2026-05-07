"""Composition root for RTT.

Provides the Runtime frozen dataclass and build_runtime factory.  All
dependency wiring lives here so that application entry points (CLI, dashboard)
need only call ``build_runtime(paths)`` to get a fully-wired Runtime, and
tests can construct a Runtime with mock adapters without touching the file
system.
"""

from __future__ import annotations

import dataclasses

from rtt.contracts import RttPaths
from rtt.sink import SinkClient, build_sink
from rtt.ingress import IngressClient, build_ingress
from rtt.core.evaluator import evaluate


@dataclasses.dataclass(frozen=True)
class Runtime:
    """Fully-wired RTT runtime.

    All fields are set once at construction time and are immutable thereafter
    (frozen dataclass).  This allows tests to construct a Runtime with
    in-memory or mock adapters without touching the real file system.

    Attributes:
        sink:      A SinkClient implementation (LocalFileSink or HttpSink).
        ingress:   An IngressClient implementation (BashHookIngress or similar).
        evaluator: The pure evaluate() callable from rtt.core.evaluator.
    """

    sink: SinkClient
    ingress: IngressClient
    evaluator: object  # the pure evaluate() callable


def build_runtime(paths: RttPaths) -> Runtime:
    """Build and return a fully-wired Runtime for the given RttPaths.

    Uses build_sink(paths) and build_ingress(paths) to construct appropriate
    adapter implementations based on environment configuration (e.g.
    RTT_SINK_URL selects HttpSink over LocalFileSink).

    Args:
        paths: RttPaths instance providing all path and configuration data.

    Returns:
        A frozen Runtime with sink, ingress, and evaluator wired up.
    """
    return Runtime(
        sink=build_sink(paths),
        ingress=build_ingress(paths),
        evaluator=evaluate,
    )


__all__ = ["Runtime", "build_runtime"]
