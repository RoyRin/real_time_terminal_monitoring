"""Tests for CommandEvent v2 schema with optional BPF fields."""

import pytest

from rtt.contracts.models import CommandEvent, COMMAND_EVENT_SCHEMA_VERSION


def test_v2_event_round_trip():
    """CommandEvent with schema_version=2 and all BPF fields validates and round-trips."""
    event = CommandEvent(
        schema_version=2,
        pid=12345,
        resolved_path="/bin/cat",
        exit_code=0,
        cmd="cat /etc/shadow",
        session_id="test-session",
        event_id="test-id",
        ts="2026-05-08T12:00:00.000000Z",
    )
    assert event.schema_version == 2
    assert event.pid == 12345
    assert event.resolved_path == "/bin/cat"
    assert event.exit_code == 0
    assert event.cmd == "cat /etc/shadow"
    assert event.session_id == "test-session"
    assert event.event_id == "test-id"
    assert event.ts == "2026-05-08T12:00:00.000000Z"

    dumped = event.model_dump()
    assert dumped["schema_version"] == 2
    assert dumped["pid"] == 12345
    assert dumped["resolved_path"] == "/bin/cat"
    assert dumped["exit_code"] == 0
    assert dumped["cmd"] == "cat /etc/shadow"
    assert dumped["session_id"] == "test-session"
    assert dumped["event_id"] == "test-id"
    assert dumped["ts"] == "2026-05-08T12:00:00.000000Z"


def test_v1_style_event_round_trip():
    """CommandEvent with schema_version=1 and None BPF fields validates successfully."""
    event = CommandEvent(
        schema_version=1,
        pid=None,
        resolved_path=None,
        exit_code=None,
        cmd="ls -la",
        session_id="test-session",
        event_id="test-id",
        ts="2026-05-08T12:00:00.000000Z",
    )
    assert event.schema_version == 1
    assert event.pid is None
    assert event.resolved_path is None
    assert event.exit_code is None

    dumped = event.model_dump()
    assert dumped["schema_version"] == 1
    assert dumped["pid"] is None
    assert dumped["resolved_path"] is None
    assert dumped["exit_code"] is None


def test_schema_version_1_still_accepted():
    """CommandEvent with schema_version=1 is still valid (backward compatible)."""
    event = CommandEvent(
        schema_version=1,
        cmd="echo hello",
        session_id="s1",
        event_id="e1",
        ts="2026-05-08T12:00:00.000000Z",
    )
    assert event.schema_version == 1


def test_schema_version_2_accepted():
    """CommandEvent with schema_version=2 is valid."""
    event = CommandEvent(
        schema_version=2,
        cmd="id",
        session_id="s2",
        event_id="e2",
        ts="2026-05-08T12:00:00.000000Z",
    )
    assert event.schema_version == 2
    assert COMMAND_EVENT_SCHEMA_VERSION == 2
