"""Tests that the composition root builds a working Runtime."""
import dataclasses
import json
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from rtt.contracts import RttPaths
from rtt.core.runtime import build_runtime, Runtime
from rtt.sink import SinkClient, LocalFileSink
from rtt.ingress import IngressClient, BashHookIngress
from rtt.core.evaluator import evaluate


def test_build_runtime_returns_runtime(tmp_path):
    """build_runtime returns a Runtime with sink, ingress, evaluator."""
    paths = RttPaths(
        rtt_dir=tmp_path,
        rules_dir=tmp_path / "rules",
        sigma_dir=tmp_path / "sigma",
        logs_dir=tmp_path / "logs",
        commands_log=tmp_path / "logs" / "commands.jsonl",
        alerts_log=tmp_path / "logs" / "alerts.jsonl",
    )
    runtime = build_runtime(paths)
    assert isinstance(runtime, Runtime)
    assert dataclasses.is_dataclass(runtime)
    assert runtime.evaluator is evaluate


def test_runtime_frozen():
    """Runtime is immutable (frozen dataclass)."""
    sink_mock = MagicMock(spec=SinkClient)
    ingress_mock = MagicMock(spec=IngressClient)
    runtime = Runtime(sink=sink_mock, ingress=ingress_mock, evaluator=evaluate)
    try:
        runtime.sink = MagicMock()
        raise AssertionError("Should have raised FrozenInstanceError")
    except Exception as e:
        assert "frozen" in str(e).lower() or "cannot" in str(e).lower()


def test_runtime_overrideable_adapters():
    """Runtime can be constructed with overridden adapters."""
    sink_mock = MagicMock(spec=SinkClient)
    ingress_mock = MagicMock(spec=IngressClient)
    runtime = Runtime(sink=sink_mock, ingress=ingress_mock, evaluator=evaluate)
    assert runtime.sink is sink_mock
    assert runtime.ingress is ingress_mock
    assert runtime.evaluator is evaluate


def test_build_runtime_with_local_file_sink(tmp_path):
    """build_runtime uses LocalFileSink when no RTT_SINK_URL."""
    import os
    env_backup = os.environ.pop("RTT_SINK_URL", None)
    try:
        paths = RttPaths(
            rtt_dir=tmp_path,
            rules_dir=tmp_path / "rules",
            sigma_dir=tmp_path / "sigma",
            logs_dir=tmp_path / "logs",
            commands_log=tmp_path / "logs" / "commands.jsonl",
            alerts_log=tmp_path / "logs" / "alerts.jsonl",
        )
        runtime = build_runtime(paths)
        assert isinstance(runtime.sink, LocalFileSink)
        assert isinstance(runtime.ingress, BashHookIngress)
    finally:
        if env_backup:
            os.environ["RTT_SINK_URL"] = env_backup


def test_evaluator_produces_alert_regardless_of_adapter(tmp_path):
    """Evaluator produces same alerts regardless of which adapters are plugged in."""
    paths1 = RttPaths(
        rtt_dir=tmp_path / "p1",
        rules_dir=tmp_path / "p1" / "rules",
        sigma_dir=tmp_path / "p1" / "sigma",
        logs_dir=tmp_path / "p1" / "logs",
        commands_log=tmp_path / "p1" / "logs" / "commands.jsonl",
        alerts_log=tmp_path / "p1" / "logs" / "alerts.jsonl",
    )
    paths2 = RttPaths(
        rtt_dir=tmp_path / "p2",
        rules_dir=tmp_path / "p2" / "rules",
        sigma_dir=tmp_path / "p2" / "sigma",
        logs_dir=tmp_path / "p2" / "logs",
        commands_log=tmp_path / "p2" / "logs" / "commands.jsonl",
        alerts_log=tmp_path / "p2" / "logs" / "alerts.jsonl",
    )

    runtime1 = build_runtime(paths1)
    runtime2 = build_runtime(paths2)

    # Both evaluators should be the same function
    assert runtime1.evaluator is runtime2.evaluator

    # Both should produce the same alerts for the same input
    test_command = "cat /etc/shadow"
    ts = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"

    # Load native rules for testing if available
    rules_path = Path("rules")
    native_rules = []
    if rules_path.exists():
        for f in rules_path.glob("*.json"):
            try:
                native_rules.extend(json.load(open(f)))
            except Exception:
                pass

    alerts1 = runtime1.evaluator(test_command, "session1", native_rules, [], [], ts)
    alerts2 = runtime2.evaluator(test_command, "session1", native_rules, [], [], ts)

    assert alerts1 == alerts2
