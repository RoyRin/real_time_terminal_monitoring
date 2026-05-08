"""Tests for BashHookIngress using real filesystem via tmp_path."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime
from pathlib import Path

import pytest

from rtt.contracts import CommandEvent, DiffEvent, RttPaths
from rtt.ingress import BashHookIngress
import rtt.ingress as ingress_module


def make_paths(tmp_path: Path) -> RttPaths:
    logs = tmp_path / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    return RttPaths(
        rtt_dir=tmp_path,
        rules_dir=tmp_path / "rules",
        sigma_dir=tmp_path / "sigma",
        logs_dir=logs,
        commands_log=logs / "commands.jsonl",
        alerts_log=logs / "alerts.jsonl",
    )


def make_ts() -> str:
    return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def make_command_event(**kwargs) -> CommandEvent:
    defaults = dict(event_id="evt-001", ts=make_ts(), cmd="ls -la", session_id="sess-test")
    defaults.update(kwargs)
    return CommandEvent(**defaults)


def make_diff_event(**kwargs) -> DiffEvent:
    defaults = dict(
        event_id="diff-001", ts=make_ts(), file_path="/etc/passwd",
        diff_text="@@ -1 +1 @@\n+evil\n", cmd="vim /etc/passwd", session_id="sess-test"
    )
    defaults.update(kwargs)
    return DiffEvent(**defaults)


async def collect(ingress: BashHookIngress) -> list:
    events = []
    async for ev in ingress.stream_events():
        events.append(ev)
    return events


def test_valid_command_event_deserializes(tmp_path, monkeypatch):
    """Valid CommandEvent JSON lines yield CommandEvent objects."""
    monkeypatch.setattr(ingress_module, "INVALID_INGRESS_EVENTS_REJECTED", 0)
    paths = make_paths(tmp_path)
    ev = make_command_event()
    paths.commands_log.write_text(ev.model_dump_json() + "\n")

    ingress = BashHookIngress(paths)
    result = asyncio.run(collect(ingress))

    assert len(result) == 1
    assert isinstance(result[0], CommandEvent)
    assert result[0].cmd == "ls -la"
    assert ingress_module.INVALID_INGRESS_EVENTS_REJECTED == 0


def test_valid_diff_event_deserializes(tmp_path, monkeypatch):
    """Valid DiffEvent JSON lines yield DiffEvent objects."""
    monkeypatch.setattr(ingress_module, "INVALID_INGRESS_EVENTS_REJECTED", 0)
    paths = make_paths(tmp_path)
    ev = make_diff_event()
    (paths.logs_dir / "diffs.jsonl").write_text(ev.model_dump_json() + "\n")

    ingress = BashHookIngress(paths)
    result = asyncio.run(collect(ingress))

    assert len(result) == 1
    assert isinstance(result[0], DiffEvent)
    assert result[0].file_path == "/etc/passwd"


def test_malformed_json_line_skipped(tmp_path, monkeypatch):
    """Non-JSON lines are skipped and increment INVALID_INGRESS_EVENTS_REJECTED."""
    monkeypatch.setattr(ingress_module, "INVALID_INGRESS_EVENTS_REJECTED", 0)
    paths = make_paths(tmp_path)
    paths.commands_log.write_text("not valid json\n")

    ingress = BashHookIngress(paths)
    result = asyncio.run(collect(ingress))

    assert result == []
    assert ingress_module.INVALID_INGRESS_EVENTS_REJECTED == 1


def test_schema_version_mismatch_rejected(tmp_path, monkeypatch):
    """Lines with wrong schema_version are skipped and counter incremented."""
    monkeypatch.setattr(ingress_module, "INVALID_INGRESS_EVENTS_REJECTED", 0)
    paths = make_paths(tmp_path)

    bad_line = json.dumps({"schema_version": 99, "event_id": "x", "ts": make_ts(), "cmd": "ls", "session_id": "s"})
    paths.commands_log.write_text(bad_line + "\n")

    ingress = BashHookIngress(paths)
    result = asyncio.run(collect(ingress))

    assert result == []
    assert ingress_module.INVALID_INGRESS_EVENTS_REJECTED == 1


def test_empty_files_yield_nothing(tmp_path, monkeypatch):
    """Empty JSONL files produce empty iterator without raising."""
    monkeypatch.setattr(ingress_module, "INVALID_INGRESS_EVENTS_REJECTED", 0)
    paths = make_paths(tmp_path)
    paths.commands_log.write_text("")

    ingress = BashHookIngress(paths)
    result = asyncio.run(collect(ingress))

    assert result == []
    assert ingress_module.INVALID_INGRESS_EVENTS_REJECTED == 0


def test_nonexistent_files_yield_nothing(tmp_path):
    """Missing JSONL files produce empty iterator without raising."""
    paths = make_paths(tmp_path)
    # Don't create any files
    ingress = BashHookIngress(paths)
    result = asyncio.run(collect(ingress))
    assert result == []


def test_is_alive_true_when_commands_log_exists(tmp_path):
    paths = make_paths(tmp_path)
    paths.commands_log.write_text("")
    ingress = BashHookIngress(paths)
    assert ingress.is_alive() is True


def test_is_alive_false_when_commands_log_missing(tmp_path):
    paths = make_paths(tmp_path)
    ingress = BashHookIngress(paths)
    assert ingress.is_alive() is False


def test_multiple_events_in_file(tmp_path, monkeypatch):
    """Multiple valid lines are all yielded."""
    monkeypatch.setattr(ingress_module, "INVALID_INGRESS_EVENTS_REJECTED", 0)
    paths = make_paths(tmp_path)
    events = [make_command_event(event_id=f"e{i}", cmd=f"cmd{i}") for i in range(3)]
    paths.commands_log.write_text("\n".join(e.model_dump_json() for e in events) + "\n")

    ingress = BashHookIngress(paths)
    result = asyncio.run(collect(ingress))

    assert len(result) == 3
    assert all(isinstance(r, CommandEvent) for r in result)


def test_mixed_valid_invalid_lines(tmp_path, monkeypatch):
    """Mix of valid and invalid lines: valid yielded, invalid skipped."""
    monkeypatch.setattr(ingress_module, "INVALID_INGRESS_EVENTS_REJECTED", 0)
    paths = make_paths(tmp_path)
    valid = make_command_event(event_id="good", cmd="ls")
    content = valid.model_dump_json() + "\nnot json\n" + valid.model_dump_json() + "\n"
    paths.commands_log.write_text(content)

    ingress = BashHookIngress(paths)
    result = asyncio.run(collect(ingress))

    assert len(result) == 2
    assert ingress_module.INVALID_INGRESS_EVENTS_REJECTED == 1


def test_bpf_stub_raises_not_implemented(tmp_path):
    """BpfRingbufIngress.stream_events() raises NotImplementedError when iterated."""
    from rtt.ingress import BpfRingbufIngress
    bpf = BpfRingbufIngress()

    async def run():
        async for _ in bpf.stream_events():
            pass

    with pytest.raises(NotImplementedError, match="BPF agent not yet implemented"):
        asyncio.run(run())
