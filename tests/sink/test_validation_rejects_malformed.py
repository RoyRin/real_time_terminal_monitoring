"""Tests verifying that malformed JSONL lines are skipped and counters incremented."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest

import rtt.sink as sink_module
from rtt.contracts import Alert, RttPaths
from rtt.sink import LocalFileSink


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_paths(tmp_path: Path) -> RttPaths:
    return RttPaths(
        rtt_dir=tmp_path,
        rules_dir=tmp_path / "rules",
        sigma_dir=tmp_path / "sigma",
        logs_dir=tmp_path / "logs",
        commands_log=tmp_path / "logs" / "commands.jsonl",
        alerts_log=tmp_path / "logs" / "alerts.jsonl",
    )


def valid_alert_json() -> str:
    ts = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"
    return (
        f'{{"schema_version":1,"ts":"{ts}","rule_id":"r1","rule_source":"native",'
        f'"description":"test","severity":"high","tags":[],"mitre":[],'
        f'"command":"id","session_id":null,"sigma_level":null,"falsepositives":[]}}'
    )


def seed_alerts_file(alerts_log: Path, lines: list[str]) -> None:
    """Write raw lines to alerts_log, creating parent dirs as needed."""
    alerts_log.parent.mkdir(parents=True, exist_ok=True)
    with open(alerts_log, "w") as fh:
        for line in lines:
            fh.write(line + "\n")


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_malformed_json_line_skipped_and_counter_incremented(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A JSON-invalid line is skipped; INVALID_ALERTS_REJECTED_ON_READ incremented."""
    paths = make_paths(tmp_path)
    monkeypatch.setattr(sink_module, "INVALID_ALERTS_REJECTED_ON_READ", 0)

    seed_alerts_file(
        paths.alerts_log,
        [
            valid_alert_json(),
            "this is not json {{{{",
            valid_alert_json(),
        ],
    )

    sink = LocalFileSink(paths)
    alerts = list(sink.read_alerts())

    assert len(alerts) == 2, "Two valid lines should be returned"
    assert sink_module.INVALID_ALERTS_REJECTED_ON_READ == 1


def test_valid_json_but_schema_violation_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Valid JSON that fails Pydantic validation is skipped and counter incremented."""
    paths = make_paths(tmp_path)
    monkeypatch.setattr(sink_module, "INVALID_ALERTS_REJECTED_ON_READ", 0)

    # Missing required 'command' field — will fail Alert.model_validate
    bad_schema = '{"schema_version":1,"ts":"2024-01-01T00:00:00.000000Z","rule_id":"x"}'

    seed_alerts_file(
        paths.alerts_log,
        [
            valid_alert_json(),
            bad_schema,
        ],
    )

    sink = LocalFileSink(paths)
    alerts = list(sink.read_alerts())

    assert len(alerts) == 1
    assert sink_module.INVALID_ALERTS_REJECTED_ON_READ == 1


def test_multiple_malformed_lines_each_increment_counter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each malformed line individually increments the counter."""
    paths = make_paths(tmp_path)
    monkeypatch.setattr(sink_module, "INVALID_ALERTS_REJECTED_ON_READ", 0)

    seed_alerts_file(
        paths.alerts_log,
        [
            "not json 1",
            "not json 2",
            "not json 3",
            valid_alert_json(),
        ],
    )

    sink = LocalFileSink(paths)
    alerts = list(sink.read_alerts())

    assert len(alerts) == 1
    assert sink_module.INVALID_ALERTS_REJECTED_ON_READ == 3


def test_empty_lines_not_counted_as_malformed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Blank lines are skipped silently without incrementing counter."""
    paths = make_paths(tmp_path)
    monkeypatch.setattr(sink_module, "INVALID_ALERTS_REJECTED_ON_READ", 0)

    seed_alerts_file(
        paths.alerts_log,
        [
            "",
            valid_alert_json(),
            "",
            "",
        ],
    )

    sink = LocalFileSink(paths)
    alerts = list(sink.read_alerts())

    assert len(alerts) == 1
    assert sink_module.INVALID_ALERTS_REJECTED_ON_READ == 0


def test_all_malformed_returns_empty_iterator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """File containing only malformed lines yields empty iterator."""
    paths = make_paths(tmp_path)
    monkeypatch.setattr(sink_module, "INVALID_ALERTS_REJECTED_ON_READ", 0)

    seed_alerts_file(
        paths.alerts_log,
        ["garbage", "more garbage"],
    )

    sink = LocalFileSink(paths)
    alerts = list(sink.read_alerts())

    assert alerts == []
    assert sink_module.INVALID_ALERTS_REJECTED_ON_READ == 2


def test_truncated_line_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A truncated (incomplete) JSON line is treated as malformed."""
    paths = make_paths(tmp_path)
    monkeypatch.setattr(sink_module, "INVALID_ALERTS_REJECTED_ON_READ", 0)

    truncated = valid_alert_json()[:30]  # cut the JSON mid-string

    seed_alerts_file(
        paths.alerts_log,
        [truncated, valid_alert_json()],
    )

    sink = LocalFileSink(paths)
    alerts = list(sink.read_alerts())

    assert len(alerts) == 1
    assert sink_module.INVALID_ALERTS_REJECTED_ON_READ == 1
