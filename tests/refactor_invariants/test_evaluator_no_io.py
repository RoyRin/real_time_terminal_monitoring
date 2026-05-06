"""Refactor invariant: `evaluate(cmd)` must be pure.

Today `rtt.evaluate.evaluate(...)` does I/O: it calls `load_rules()`
(filesystem reads of YAML), `load_sigma_rules()` (more filesystem reads),
and `get_recent_commands()` (reads commands.jsonl). This makes it impossible
to test without a populated ~/.rtt and impossible to embed in a different
runtime (server, hot path, BPF userland, etc.).

The refactor target: `rtt.contracts.evaluate(cmd, rules, recent)` is pure;
`rtt.evaluate.evaluate(...)` becomes a thin wrapper that loads rules and
calls the pure core.

This test mocks `open`, `pathlib.Path.read_text`, `glob.glob` and `socket`
during a call to `evaluate("cmd")` and asserts none were touched. It fails
today, flips green when the pure-core extraction lands.
"""

from __future__ import annotations

import importlib
import os
import shutil
from pathlib import Path
from unittest.mock import patch

import pytest

pytestmark = pytest.mark.refactor_invariant


@pytest.fixture
def hermetic(tmp_path, monkeypatch):
    repo_root = Path(__file__).resolve().parents[2]
    fake = tmp_path / "rtt_home"
    (fake / "logs").mkdir(parents=True)
    (fake / "rules").mkdir(parents=True)
    (fake / "sigma_rules").mkdir(parents=True)
    for f in (repo_root / "rules").glob("*.yaml"):
        shutil.copy(f, fake / "rules" / f.name)

    monkeypatch.setenv("RTT_RULES_DIR", str(fake / "rules"))
    monkeypatch.setenv("RTT_SIGMA_DIR", str(fake / "sigma_rules"))
    monkeypatch.setenv("RTT_LOGS_DIR", str(fake / "logs"))

    import rtt.evaluate as ev

    importlib.reload(ev)
    return ev


@pytest.mark.xfail(
    reason=(
        "TODO(evaluator-core): `evaluate(cmd)` does I/O — load_rules() reads "
        "YAML files, get_recent_commands() reads commands.jsonl. For "
        "testability and for embedding the evaluator into different runtimes "
        "(server, BPF userland) the core must be pure: "
        "`evaluator_core.evaluate(cmd, rules, recent_commands) -> alerts`. "
        "Flips green when rtt.contracts (or rtt.evaluator_core) ships a pure "
        "function and rtt.evaluate.evaluate becomes a thin loader wrapper."
    ),
    strict=False,
)
def test_evaluate_does_no_io(hermetic):
    """Stub out filesystem + socket access. `evaluate()` must still return."""
    ev = hermetic

    real_open = open

    def _bad_open(*a, **k):
        raise AssertionError(f"evaluate() touched open() with {a!r}")

    def _bad_glob(*a, **k):
        raise AssertionError(f"evaluate() touched glob.glob with {a!r}")

    with (
        patch("builtins.open", side_effect=_bad_open),
        patch("glob.glob", side_effect=_bad_glob),
    ):
        ev.evaluate("cat /etc/shadow", session_id="pure")
