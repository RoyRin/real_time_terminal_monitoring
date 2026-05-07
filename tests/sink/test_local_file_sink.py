"""Tests for LocalFileSink using real filesystem via tmp_path."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest

from rtt.contracts import Alert, CommandEvent, DiffEvent, RttPaths
from rtt.sink import LocalFileSink, build_sink


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_paths(tmp_path: Path) -> RttPaths:
    """Create a test RttPaths pointing at tmp_path."""
    return RttPaths(
        rtt_dir=tmp_path,
        rules_dir=tmp_path / "rules",
        sigma_dir=tmp_path / "sigma",
        logs_dir=tmp_path / "logs",
        commands_log=tmp_path / "logs" / "commands.jsonl",
        alerts_log=tmp_path / "logs" / "alerts.jsonl",
    )


def make_alert(**kwargs) -> Alert:
    defaults = dict(
        ts=datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z",
        rule_id="test-rule",
        rule_source="native",
        description="test alert",
        severity="high",
        command="id",
    )
    defaults.update(kwargs)
    return Alert(**defaults)


def make_command_event(**kwargs) -> CommandEvent:
    defaults = dict(
        event_id="evt-001",
        ts=datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z",
        cmd="ls -la",
        session_id="sess-abc",
    )
    defaults.update(kwargs)
    return CommandEvent(**defaults)


def make_diff_event(**kwargs) -> DiffEvent:
    defaults = dict(
        event_id="diff-001",
        ts=datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z",
        file_path="/etc/passwd",
        diff_text="@@ -1 +1 @@\n+evil line\n",
        cmd="vim /etc/passwd",
        session_id="sess-abc",
    )
    defaults.update(kwargs)
    return DiffEvent(**defaults)


# ---------------------------------------------------------------------------
# Alert round-trip
# ---------------------------------------------------------------------------


def test_write_read_alert_roundtrip(tmp_path: Path) -> None:
    paths = make_paths(tmp_path)
    sink = LocalFileSink(paths)
    alert = make_alert()
    sink.write_alert(alert)
    alerts = list(sink.read_alerts())
    assert len(alerts) == 1
    assert alerts[0].rule_id == "test-rule"
    assert alerts[0].command == "id"


def test_multiple_alerts_preserved_in_order(tmp_path: Path) -> None:
    paths = make_paths(tmp_path)
    sink = LocalFileSink(paths)
    a1 = make_alert(rule_id="rule-1", command="whoami")
    a2 = make_alert(rule_id="rule-2", command="curl evil.com")
    sink.write_alert(a1)
    sink.write_alert(a2)
    alerts = list(sink.read_alerts())
    assert len(alerts) == 2
    assert alerts[0].rule_id == "rule-1"
    assert alerts[1].rule_id == "rule-2"


def test_empty_file_returns_empty_iterator(tmp_path: Path) -> None:
    paths = make_paths(tmp_path)
    sink = LocalFileSink(paths)
    # Create the log file but leave it empty
    paths.logs_dir.mkdir(parents=True, exist_ok=True)
    paths.alerts_log.touch()
    alerts = list(sink.read_alerts())
    assert alerts == []


def test_nonexistent_file_returns_empty_iterator(tmp_path: Path) -> None:
    paths = make_paths(tmp_path)
    sink = LocalFileSink(paths)
    assert not paths.alerts_log.exists()
    alerts = list(sink.read_alerts())
    assert alerts == []


def test_read_alerts_since_filter(tmp_path: Path) -> None:
    paths = make_paths(tmp_path)
    sink = LocalFileSink(paths)
    # Write an alert with an explicit early timestamp
    early = make_alert(ts="2020-01-01T00:00:00.000000Z", rule_id="old")
    recent = make_alert(ts="2030-01-01T00:00:00.000000Z", rule_id="new")
    sink.write_alert(early)
    sink.write_alert(recent)

    since = datetime(2025, 1, 1)
    alerts = list(sink.read_alerts(since=since))
    assert len(alerts) == 1
    assert alerts[0].rule_id == "new"


# ---------------------------------------------------------------------------
# CommandEvent
# ---------------------------------------------------------------------------


def test_write_read_command_roundtrip(tmp_path: Path) -> None:
    paths = make_paths(tmp_path)
    sink = LocalFileSink(paths)
    event = make_command_event()
    sink.write_command(event)
    commands = list(sink.read_commands(session_id=None, limit=10))
    assert len(commands) == 1
    assert commands[0].cmd == "ls -la"


def test_read_commands_session_filter(tmp_path: Path) -> None:
    paths = make_paths(tmp_path)
    sink = LocalFileSink(paths)
    e1 = make_command_event(event_id="e1", session_id="sess-A", cmd="whoami")
    e2 = make_command_event(event_id="e2", session_id="sess-B", cmd="id")
    sink.write_command(e1)
    sink.write_command(e2)
    cmds = list(sink.read_commands(session_id="sess-A", limit=10))
    assert len(cmds) == 1
    assert cmds[0].session_id == "sess-A"


def test_read_commands_limit(tmp_path: Path) -> None:
    paths = make_paths(tmp_path)
    sink = LocalFileSink(paths)
    for i in range(5):
        sink.write_command(make_command_event(event_id=f"e{i}", cmd=f"cmd{i}"))
    cmds = list(sink.read_commands(session_id=None, limit=3))
    assert len(cmds) == 3


def test_read_commands_nonexistent_returns_empty(tmp_path: Path) -> None:
    paths = make_paths(tmp_path)
    sink = LocalFileSink(paths)
    assert not paths.commands_log.exists()
    cmds = list(sink.read_commands(session_id=None, limit=10))
    assert cmds == []


# ---------------------------------------------------------------------------
# DiffEvent
# ---------------------------------------------------------------------------


def test_write_read_diff_roundtrip(tmp_path: Path) -> None:
    paths = make_paths(tmp_path)
    sink = LocalFileSink(paths)
    event = make_diff_event()
    sink.write_diff(event)
    diffs = list(sink.read_diffs())
    assert len(diffs) == 1
    assert diffs[0].file_path == "/etc/passwd"


def test_read_diffs_nonexistent_returns_empty(tmp_path: Path) -> None:
    paths = make_paths(tmp_path)
    sink = LocalFileSink(paths)
    diffs = list(sink.read_diffs())
    assert diffs == []


# ---------------------------------------------------------------------------
# build_sink factory
# ---------------------------------------------------------------------------


def test_build_sink_returns_local_file_sink_without_url(tmp_path: Path) -> None:
    paths = make_paths(tmp_path)
    sink = build_sink(paths)
    assert isinstance(sink, LocalFileSink)


def test_build_sink_returns_http_sink_with_url(tmp_path: Path) -> None:
    from rtt.sink import HttpSink

    paths = RttPaths(
        rtt_dir=tmp_path,
        rules_dir=tmp_path / "rules",
        sigma_dir=tmp_path / "sigma",
        logs_dir=tmp_path / "logs",
        commands_log=tmp_path / "logs" / "commands.jsonl",
        alerts_log=tmp_path / "logs" / "alerts.jsonl",
        sink_url="http://localhost:9000",
    )
    sink = build_sink(paths)
    assert isinstance(sink, HttpSink)
