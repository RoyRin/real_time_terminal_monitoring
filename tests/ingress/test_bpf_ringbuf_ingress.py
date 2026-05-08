"""Unit tests for BpfRingbufIngress using mocked subprocess."""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
from unittest.mock import MagicMock, patch

import pytest

from rtt.contracts import CommandEvent
from rtt.ingress import BpfRingbufIngress
import rtt.ingress as ingress_module


def make_ce_json(cmd: str = "ls", **kwargs) -> str:
    """Build a valid CommandEvent JSON line."""
    from datetime import datetime
    import uuid
    data = {
        "cmd": cmd,
        "session_id": "test-session",
        "schema_version": 2,
        "event_id": str(uuid.uuid4()),
        "ts": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z",
        **kwargs,
    }
    return json.dumps(data)


# Test 1: stream_events yields CommandEvent from valid JSON line
def test_stream_events_yields_command_event():
    """Valid JSON lines are parsed into CommandEvent objects."""
    line = make_ce_json("echo hello", pid=1234, resolved_path="/bin/echo")

    mock_stdout = MagicMock()
    # readline returns the line then empty string (EOF)
    mock_stdout.readline.side_effect = [line + "\n", ""]

    mock_proc = MagicMock()
    mock_proc.stdout = mock_stdout
    mock_proc.poll.return_value = None

    with patch("subprocess.Popen", return_value=mock_proc):
        ingress = BpfRingbufIngress("/fake/rtt-bpf-agent")

        async def run():
            events = []
            async for event in ingress.stream_events():
                events.append(event)
            return events

        events = asyncio.run(run())

    assert len(events) == 1
    assert isinstance(events[0], CommandEvent)
    assert events[0].cmd == "echo hello"
    assert events[0].pid == 1234
    assert events[0].resolved_path == "/bin/echo"


# Test 2: invalid JSON lines are skipped and counter incremented
def test_stream_events_skips_invalid_json():
    """Lines failing JSON parse are skipped; counter incremented."""
    valid_line = make_ce_json("ls")
    invalid_line = "not valid json{"

    mock_stdout = MagicMock()
    mock_stdout.readline.side_effect = [invalid_line + "\n", valid_line + "\n", ""]

    mock_proc = MagicMock()
    mock_proc.stdout = mock_stdout
    mock_proc.poll.return_value = None

    original_count = ingress_module.INVALID_INGRESS_EVENTS_REJECTED

    with patch("subprocess.Popen", return_value=mock_proc):
        ingress = BpfRingbufIngress("/fake/rtt-bpf-agent")

        async def run():
            events = []
            async for event in ingress.stream_events():
                events.append(event)
            return events

        events = asyncio.run(run())

    assert len(events) == 1
    assert ingress_module.INVALID_INGRESS_EVENTS_REJECTED == original_count + 1


# Test 3: Pydantic validation failures are skipped and counter incremented
def test_stream_events_skips_invalid_schema():
    """Lines passing JSON but failing Pydantic are skipped; counter incremented."""
    # Missing required fields
    bad_event = json.dumps({"cmd": "ls", "not_valid": True})
    valid_line = make_ce_json("pwd")

    mock_stdout = MagicMock()
    mock_stdout.readline.side_effect = [bad_event + "\n", valid_line + "\n", ""]

    mock_proc = MagicMock()
    mock_proc.stdout = mock_stdout
    mock_proc.poll.return_value = None

    original_count = ingress_module.INVALID_INGRESS_EVENTS_REJECTED

    with patch("subprocess.Popen", return_value=mock_proc):
        ingress = BpfRingbufIngress("/fake/rtt-bpf-agent")

        async def run():
            events = []
            async for event in ingress.stream_events():
                events.append(event)
            return events

        events = asyncio.run(run())

    assert len(events) == 1
    assert ingress_module.INVALID_INGRESS_EVENTS_REJECTED == original_count + 1


# Test 4: is_alive() returns True when subprocess running
def test_is_alive_true_when_running():
    """is_alive() returns True while agent subprocess is running."""
    mock_proc = MagicMock()
    mock_proc.poll.return_value = None  # still running
    mock_proc.stdout = MagicMock()
    mock_proc.stdout.readline.return_value = ""

    with patch("subprocess.Popen", return_value=mock_proc):
        ingress = BpfRingbufIngress("/fake/rtt-bpf-agent")

        async def run():
            # Start the generator (starts subprocess)
            gen = ingress.stream_events()
            try:
                await gen.__anext__()
            except StopAsyncIteration:
                pass
            return ingress.is_alive()

        result = asyncio.run(run())

    assert result is True


# Test 5: is_alive() returns False before stream_events called
def test_is_alive_false_initially():
    """is_alive() returns False before stream_events() is started."""
    ingress = BpfRingbufIngress("/fake/rtt-bpf-agent")
    assert ingress.is_alive() is False


# Test 6: agent_path defaults to env var
def test_agent_path_from_env(monkeypatch):
    """agent_path defaults to RTT_BPF_AGENT_PATH env var."""
    monkeypatch.setenv("RTT_BPF_AGENT_PATH", "/custom/path/rtt-bpf-agent")
    ingress = BpfRingbufIngress()
    assert ingress._agent_path == "/custom/path/rtt-bpf-agent"


# Test 7: agent_path defaults to /opt/rtt/rtt-bpf-agent when env unset
def test_agent_path_default(monkeypatch):
    """agent_path defaults to /opt/rtt/rtt-bpf-agent when no env var."""
    monkeypatch.delenv("RTT_BPF_AGENT_PATH", raising=False)
    ingress = BpfRingbufIngress()
    assert ingress._agent_path == "/opt/rtt/rtt-bpf-agent"


# Test 8: explicit path overrides env var
def test_agent_path_explicit_overrides_env(monkeypatch):
    """Explicit agent_path overrides RTT_BPF_AGENT_PATH env var."""
    monkeypatch.setenv("RTT_BPF_AGENT_PATH", "/env/path")
    ingress = BpfRingbufIngress("/explicit/path")
    assert ingress._agent_path == "/explicit/path"


# Test 9: v2 event with all fields populated round-trips correctly
def test_stream_events_v2_all_fields():
    """CommandEvent v2 with pid, resolved_path, exit_code all populated."""
    line = make_ce_json("cat /etc/shadow", pid=42, resolved_path="/bin/cat", exit_code=0)

    mock_stdout = MagicMock()
    mock_stdout.readline.side_effect = [line + "\n", ""]

    mock_proc = MagicMock()
    mock_proc.stdout = mock_stdout
    mock_proc.poll.return_value = None

    with patch("subprocess.Popen", return_value=mock_proc):
        ingress = BpfRingbufIngress("/fake/rtt-bpf-agent")

        async def run():
            events = []
            async for event in ingress.stream_events():
                events.append(event)
            return events

        events = asyncio.run(run())

    assert len(events) == 1
    assert events[0].pid == 42
    assert events[0].resolved_path == "/bin/cat"
    assert events[0].exit_code == 0
    assert events[0].schema_version == 2


# Test 10: build_ingress factory routes bpf correctly
def test_factory_dispatches_to_bpf_ringbuf_ingress():
    """build_ingress() with ingress_kind=bpf returns BpfRingbufIngress."""
    from rtt.ingress import build_ingress
    from rtt.contracts import RttPaths
    import pathlib

    paths = RttPaths(
        rtt_dir=pathlib.Path("/tmp"),
        rules_dir=pathlib.Path("/tmp/rules"),
        sigma_dir=pathlib.Path("/tmp/sigma"),
        logs_dir=pathlib.Path("/tmp/logs"),
        commands_log=pathlib.Path("/tmp/logs/commands.jsonl"),
        alerts_log=pathlib.Path("/tmp/logs/alerts.jsonl"),
        ingress_kind="bpf",
    )
    ingress = build_ingress(paths)
    assert isinstance(ingress, BpfRingbufIngress)
