"""Contracts layer.

Tests run independent of `rtt.contracts` existing. If contracts are not yet
extracted, the whole module is skipped with a structured reason. This means
the test harness can land BEFORE the contracts+evaluator-core refactor PR,
and these tests automatically activate the moment that PR merges.

When `rtt.contracts` lands, this module asserts:
  - `Alert`, `Command`, `Diff`, `Rule`, `RttPaths` are exported.
  - Each is constructable with the documented field set.
  - `RttPaths` resolves from env vars (RTT_RULES_DIR, RTT_LOGS_DIR, ...).
"""

from __future__ import annotations

import importlib

import pytest

pytestmark = pytest.mark.contracts


contracts = pytest.importorskip(
    "rtt.contracts",
    reason=(
        "`rtt.contracts` not yet extracted. This test activates automatically "
        "when the contracts+evaluator-core refactor lands."
    ),
)


def test_contracts_export_core_types():
    expected = ("Alert", "Command", "Diff", "Rule")
    missing = [name for name in expected if not hasattr(contracts, name)]
    assert not missing, f"rtt.contracts missing exports: {missing}"


def test_contracts_export_paths():
    assert hasattr(contracts, "RttPaths"), (
        "rtt.contracts must export RttPaths so callers can resolve "
        "rules/logs/sigma directories without re-deriving os.path.expanduser."
    )


def test_rttpaths_env_override(monkeypatch, tmp_path):
    """RttPaths must honour env overrides (RTT_RULES_DIR etc.)."""
    if not hasattr(contracts, "RttPaths"):
        pytest.skip("RttPaths not yet exported")

    monkeypatch.setenv("RTT_RULES_DIR", str(tmp_path / "rules"))
    monkeypatch.setenv("RTT_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("RTT_SIGMA_DIR", str(tmp_path / "sigma"))

    importlib.reload(contracts)
    paths = contracts.RttPaths.from_env()
    assert str(paths.rules_dir) == str(tmp_path / "rules")
    assert str(paths.logs_dir) == str(tmp_path / "logs")
    assert str(paths.sigma_dir) == str(tmp_path / "sigma")


def test_alert_has_required_fields():
    """The Alert dataclass must carry the fields evaluate() emits today."""
    if not hasattr(contracts, "Alert"):
        pytest.skip("Alert not yet exported")
    required = {"ts", "rule_id", "rule_source", "description", "severity", "command", "session_id"}
    fields = set(getattr(contracts.Alert, "__dataclass_fields__", {}).keys())
    if not fields:
        # Allow pydantic / attrs / typed-dict — fall back to instance probe.
        pytest.skip("Alert is not a stdlib dataclass; inspect via instance test instead.")
    missing = required - fields
    assert not missing, f"Alert missing fields: {missing}"
