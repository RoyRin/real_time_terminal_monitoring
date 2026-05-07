"""Tests for HttpSink retry logic using httpx.MockTransport."""

from __future__ import annotations

from datetime import datetime
from unittest.mock import patch

import httpx
import pytest

import rtt.sink as sink_module
from rtt.contracts import Alert
from rtt.sink import HttpSink


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_alert(**kwargs) -> Alert:
    defaults = dict(
        ts=datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z",
        rule_id="test",
        rule_source="native",
        description="test",
        severity="high",
        command="id",
    )
    defaults.update(kwargs)
    return Alert(**defaults)


# ---------------------------------------------------------------------------
# Retry tests
# ---------------------------------------------------------------------------


def test_5xx_retries_3_times_then_drops(monkeypatch: pytest.MonkeyPatch) -> None:
    """After 3 consecutive 503 responses HttpSink drops and increments SINK_HTTP_DROPS."""
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        return httpx.Response(503)

    transport = httpx.MockTransport(handler)

    # Patch time.sleep to avoid real delays in tests
    monkeypatch.setattr("rtt.sink.time.sleep", lambda _: None)

    initial_drops = sink_module.SINK_HTTP_DROPS
    sink = HttpSink("http://test.invalid", transport=transport)
    sink.write_alert(make_alert())

    assert call_count == 3, f"Expected 3 attempts, got {call_count}"
    assert sink_module.SINK_HTTP_DROPS == initial_drops + 1


def test_5xx_then_200_succeeds_no_drop(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two 5xx followed by a 200: should succeed without incrementing SINK_HTTP_DROPS."""
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        if call_count < 3:
            return httpx.Response(503)
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr("rtt.sink.time.sleep", lambda _: None)

    initial_drops = sink_module.SINK_HTTP_DROPS
    sink = HttpSink("http://test.invalid", transport=transport)
    sink.write_alert(make_alert())

    assert call_count == 3
    assert sink_module.SINK_HTTP_DROPS == initial_drops  # no drop


def test_immediate_200_no_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    """A 200 on first attempt: exactly 1 call, no drop."""
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr("rtt.sink.time.sleep", lambda _: None)

    initial_drops = sink_module.SINK_HTTP_DROPS
    sink = HttpSink("http://test.invalid", transport=transport)
    sink.write_alert(make_alert())

    assert call_count == 1
    assert sink_module.SINK_HTTP_DROPS == initial_drops


def test_4xx_not_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    """4xx response is not retried (client error); drops after 1 attempt? No — 4xx < 500, returns immediately."""
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr("rtt.sink.time.sleep", lambda _: None)

    initial_drops = sink_module.SINK_HTTP_DROPS
    sink = HttpSink("http://test.invalid", transport=transport)
    sink.write_alert(make_alert())

    # 404 < 500, so it returns immediately without retry and without drop
    assert call_count == 1
    assert sink_module.SINK_HTTP_DROPS == initial_drops


def test_network_error_retries_and_drops(monkeypatch: pytest.MonkeyPatch) -> None:
    """Network-level errors (RequestError) are retried 3 times then dropped."""
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        raise httpx.ConnectError("connection refused")

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr("rtt.sink.time.sleep", lambda _: None)

    initial_drops = sink_module.SINK_HTTP_DROPS
    sink = HttpSink("http://test.invalid", transport=transport)
    sink.write_alert(make_alert())

    assert call_count == 3
    assert sink_module.SINK_HTTP_DROPS == initial_drops + 1


def test_write_command_posts_to_events_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    """write_command POSTs to /events."""
    from rtt.contracts import CommandEvent

    received_paths = []

    def handler(request: httpx.Request) -> httpx.Response:
        received_paths.append(request.url.path)
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr("rtt.sink.time.sleep", lambda _: None)

    sink = HttpSink("http://test.invalid", transport=transport)
    event = CommandEvent(
        event_id="e1",
        ts=datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z",
        cmd="ls",
        session_id="sess-1",
    )
    sink.write_command(event)
    assert received_paths == ["/events"]


def test_model_dump_json_used_not_hand_rolled(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify model_dump_json() is used (body is valid Alert JSON with schema_version)."""
    bodies = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(request.content.decode())
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr("rtt.sink.time.sleep", lambda _: None)

    import json

    sink = HttpSink("http://test.invalid", transport=transport)
    alert = make_alert(rule_id="schema-check")
    sink.write_alert(alert)

    assert len(bodies) == 1
    data = json.loads(bodies[0])
    assert data["schema_version"] == 1
    assert data["rule_id"] == "schema-check"
