"""Tests for contract enforcement at cross-component boundaries.

Story 5: Ensures that malformed data at ingress/egress boundaries is
rejected with proper counters and typed errors, not silently swallowed.
"""

from __future__ import annotations

import importlib
import json
import os
import threading
import time
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.contracts

# ---------------------------------------------------------------------------
# (a) Malformed CommandEvent at ingress boundary
# ---------------------------------------------------------------------------


def test_malformed_command_event_increments_counter(tmp_path, monkeypatch):
    """A malformed ingress event (missing required field) must be skipped
    and INVALID_INGRESS_EVENTS_REJECTED must be incremented.
    """
    monkeypatch.setenv("RTT_RULES_DIR", str(tmp_path / "rules"))
    monkeypatch.setenv("RTT_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("RTT_SIGMA_DIR", str(tmp_path / "sigma"))

    # Ensure logs dir and commands.jsonl exist
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir(parents=True)
    commands_log = logs_dir / "commands.jsonl"

    # Write one valid and one malformed (missing cmd field) line
    valid_event = {
        "schema_version": 1,
        "event_id": "evt-001",
        "ts": "2024-01-01T00:00:00.000000Z",
        "cmd": "ls -la",
        "session_id": "sess-abc",
    }
    # Missing required fields: event_id, ts, cmd, session_id
    malformed_event = {"not_a_command": True}

    with open(str(commands_log), "w") as f:
        f.write(json.dumps(valid_event) + "\n")
        f.write(json.dumps(malformed_event) + "\n")

    import rtt.evaluate as ev_mod
    importlib.reload(ev_mod)

    # Reset counter after reload (module-level starts at 0)
    ev_mod.INVALID_INGRESS_EVENTS_REJECTED = 0

    # Call get_recent_commands_validated to process the log
    result = ev_mod.get_recent_commands_validated("sess-abc", window=10)

    assert ev_mod.INVALID_INGRESS_EVENTS_REJECTED == 1, (
        f"Expected 1 rejected ingress event, got {ev_mod.INVALID_INGRESS_EVENTS_REJECTED}"
    )
    assert result == ["ls -la"], f"Unexpected result: {result}"


# ---------------------------------------------------------------------------
# (b) Malformed Alert dict at log_alerts boundary
# ---------------------------------------------------------------------------


def test_malformed_alert_increments_counter(tmp_path, monkeypatch):
    """A malformed alert dict at log_alerts must be skipped and
    INVALID_ALERTS_REJECTED must be incremented.
    """
    monkeypatch.setenv("RTT_RULES_DIR", str(tmp_path / "rules"))
    monkeypatch.setenv("RTT_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("RTT_SIGMA_DIR", str(tmp_path / "sigma"))

    logs_dir = tmp_path / "logs"
    logs_dir.mkdir(parents=True)

    import rtt.evaluate as ev_mod
    importlib.reload(ev_mod)

    ev_mod.INVALID_ALERTS_REJECTED = 0

    valid_alert = {
        "schema_version": 1,
        "ts": "2024-01-01T00:00:00.000000Z",
        "rule_id": "test_rule",
        "rule_source": "native",
        "description": "Test alert",
        "severity": "high",
        "command": "cat /etc/shadow",
        "session_id": "sess-001",
    }
    # Extra forbidden field — triggers extra="forbid"
    malformed_alert = dict(valid_alert)
    malformed_alert["unexpected_field"] = "oops"

    ev_mod.log_alerts([valid_alert, malformed_alert])

    assert ev_mod.INVALID_ALERTS_REJECTED == 1, (
        f"Expected 1 rejected alert, got {ev_mod.INVALID_ALERTS_REJECTED}"
    )
    # Valid alert must still be written
    alerts_log = logs_dir / "alerts.jsonl"
    assert alerts_log.exists(), "alerts.jsonl should exist"
    written_lines = [l for l in alerts_log.read_text().splitlines() if l.strip()]
    assert len(written_lines) == 1, (
        f"Expected 1 written alert, got {len(written_lines)}: {written_lines}"
    )


# ---------------------------------------------------------------------------
# (c) Malformed YAML rule → raises typed error with file path
# ---------------------------------------------------------------------------


def test_bad_yaml_rule_raises_with_file_path(tmp_path, monkeypatch):
    """A YAML rule file with invalid content must raise ValueError containing
    the offending file path, not silently continue.
    """
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir(parents=True)

    bad_rule_file = rules_dir / "bad_rule.yaml"
    # Write YAML that parses but produces non-list content that causes a
    # cascade exception. Use truly broken YAML syntax to trigger parse error.
    bad_rule_file.write_text(": invalid: yaml: content\n\tbad indentation\n")

    monkeypatch.setenv("RTT_RULES_DIR", str(rules_dir))
    monkeypatch.setenv("RTT_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("RTT_SIGMA_DIR", str(tmp_path / "sigma"))

    import rtt.evaluate as ev_mod
    importlib.reload(ev_mod)

    with pytest.raises(ValueError) as exc_info:
        ev_mod.load_rules(rules_dir=str(rules_dir))

    error_msg = str(exc_info.value)
    assert str(bad_rule_file) in error_msg or "bad_rule.yaml" in error_msg, (
        f"Error message should contain the file path. Got: {error_msg!r}"
    )


# ---------------------------------------------------------------------------
# (d) Oversized event → handled gracefully within acceptable time
# ---------------------------------------------------------------------------


def test_oversized_command_event_validated_quickly():
    """An oversized command (10 KB+) must either validate or be rejected
    within an acceptable time limit (no hang / infinite loop).
    """
    from rtt.contracts import CommandEvent
    from pydantic import ValidationError

    oversized_cmd = "x" * 10_240  # 10 KB
    event_data = {
        "schema_version": 1,
        "event_id": "evt-oversized",
        "ts": "2024-01-01T00:00:00.000000Z",
        "cmd": oversized_cmd,
        "session_id": "sess-large",
    }

    start = time.monotonic()
    try:
        evt = CommandEvent.model_validate(event_data)
        assert evt.cmd == oversized_cmd
    except ValidationError:
        pass  # Rejection is also acceptable
    elapsed = time.monotonic() - start

    assert elapsed < 2.0, (
        f"Oversized event validation took too long: {elapsed:.3f}s"
    )


# ---------------------------------------------------------------------------
# (e) Concurrent writes to commands.jsonl are append-atomic
# ---------------------------------------------------------------------------


def test_concurrent_append_to_commands_jsonl(tmp_path):
    """Multiple threads writing to commands.jsonl must not corrupt lines.

    This documents the append-atomic invariant: each line written via
    open(path, 'a') + write(json + newline) must be a complete, parseable
    JSON object. Partial writes from concurrent appenders should not appear.
    """
    commands_log = tmp_path / "commands.jsonl"

    num_threads = 10
    writes_per_thread = 50

    def writer(thread_id: int):
        for i in range(writes_per_thread):
            line = json.dumps({
                "schema_version": 1,
                "event_id": f"evt-{thread_id}-{i}",
                "ts": "2024-01-01T00:00:00.000000Z",
                "cmd": f"cmd from thread {thread_id} iteration {i}",
                "session_id": f"sess-{thread_id}",
            }) + "\n"
            with open(str(commands_log), "a") as f:
                f.write(line)

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(num_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    # Verify all lines are valid JSON (no corruption / partial writes)
    lines = commands_log.read_text().splitlines()
    assert len(lines) == num_threads * writes_per_thread, (
        f"Expected {num_threads * writes_per_thread} lines, got {len(lines)}"
    )
    for idx, line in enumerate(lines):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as e:
            pytest.fail(f"Line {idx} is not valid JSON: {e!r}\n  Line: {line!r}")
        assert "event_id" in obj, f"Line {idx} missing event_id: {obj}"
