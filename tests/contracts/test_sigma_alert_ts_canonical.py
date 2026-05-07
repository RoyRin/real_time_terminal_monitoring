"""Contract test: every sigma alert produced by the live evaluator must
carry a canonical UTC timestamp that round-trips through both
``Alert.model_validate`` and ``datetime.fromisoformat``.

This pins the egress format that the RTT dashboard frontend depends on.
``new Date(...)`` in the browser rejects the legacy ``...+00:00Z``
double-suffix form (the pre-PR#4 sigma drift) and renders the alert card
as "Invalid Date". Catching this at the contract layer means a future
regression in sigma timestamp emission fails CI instead of silently
corrupting the dashboard.

Why this is stronger than ``test_alert_timestamp_canonical``:
that test is captured as ``xfail(strict=False)`` so an xpass does not
fail the suite if it ever flips back. This one is a hard assertion at
the boundary the dashboard actually reads from.
"""

from __future__ import annotations

import importlib
import shutil
from datetime import datetime
from pathlib import Path

import pytest

pytestmark = pytest.mark.contracts


@pytest.fixture
def evaluator(tmp_path, monkeypatch):
    repo_root = Path(__file__).resolve().parents[2]
    fake = tmp_path / "rtt_home"
    (fake / "logs").mkdir(parents=True)
    (fake / "rules").mkdir(parents=True)
    (fake / "sigma_rules").mkdir(parents=True)
    for f in (repo_root / "rules").glob("*.yaml"):
        shutil.copy(f, fake / "rules" / f.name)
    sigma_src = repo_root / "sigma_rules"
    if sigma_src.exists():
        shutil.copytree(sigma_src, fake / "sigma_rules", dirs_exist_ok=True)

    monkeypatch.setenv("RTT_RULES_DIR", str(fake / "rules"))
    monkeypatch.setenv("RTT_SIGMA_DIR", str(fake / "sigma_rules"))
    monkeypatch.setenv("RTT_LOGS_DIR", str(fake / "logs"))

    import rtt.evaluate as ev

    importlib.reload(ev)
    return ev


def test_sigma_alert_ts_round_trips_through_alert_model(evaluator):
    """A sigma alert from the live evaluator must (a) pass
    ``Alert.model_validate`` and (b) round-trip through
    ``datetime.fromisoformat`` after the canonical Z->+00:00 swap."""
    from rtt.contracts import Alert

    alerts = evaluator.evaluate(
        "cat /etc/shadow > /dev/null", session_id="contract-sigma"
    )

    sigma_alerts = [a for a in alerts if a.get("rule_source") == "sigma"]
    assert sigma_alerts, (
        "Expected at least one sigma alert from `cat /etc/shadow`; "
        f"got: {[a.get('rule_id') for a in alerts]}"
    )

    for alert in sigma_alerts:
        # (a) Pydantic contract — rejects '+00:00' substrings and missing 'Z'.
        validated = Alert.model_validate(alert)

        # (b) Round-trip parse — the same operation the dashboard frontend
        # does via `new Date(...)`. The canonical form ends with 'Z' and
        # ``datetime.fromisoformat`` only accepts '+00:00' as a UTC marker
        # in 3.10, so we swap before parsing.
        ts = validated.ts
        assert ts.endswith("Z"), f"sigma ts must end with 'Z', got {ts!r}"
        assert "+00:00" not in ts, (
            f"sigma ts must not contain '+00:00' offset (the legacy "
            f"double-suffix bug): {ts!r}"
        )
        datetime.fromisoformat(ts[:-1] + "+00:00")
