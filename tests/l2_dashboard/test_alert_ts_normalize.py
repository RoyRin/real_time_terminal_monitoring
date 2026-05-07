"""Egress-boundary normalization for legacy sigma alert timestamps.

The dashboard's docker volume (``web_rtt-logs``) persists across image
rebuilds, so it can hold lines written by a pre-PR#4 sigma loader. Those
lines carry the ``...+00:00Z`` double-suffix that breaks ``new Date(...)``
in the browser. The broadcaster's normalizer rewrites them to canonical
form *before* validation so the frontend never sees Invalid Date.

Catches a failure mode that the in-process Alert.model_validate alone
cannot: a stale persisted log paired with a freshly-built dashboard.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
DASHBOARD_DIR = REPO_ROOT / "services" / "rtt-dashboard"


@pytest.fixture
def app_module(monkeypatch):
    monkeypatch.syspath_prepend(str(DASHBOARD_DIR))
    if "app" in sys.modules:
        importlib.reload(sys.modules["app"])
    import app as _app  # type: ignore[import-not-found]
    return _app


def test_normalize_strips_legacy_double_suffix(app_module):
    legacy = {
        "schema_version": 1,
        "ts": "2026-05-07T15:51:51.552447+00:00Z",
        "rule_id": "sigma_8c3a2f5b",
        "rule_source": "sigma",
        "description": "System Password File Access",
        "severity": "high",
        "command": "cat /etc/shadow",
    }
    normalized = app_module._normalize_alert_ts(legacy)
    assert normalized["ts"] == "2026-05-07T15:51:51.552447Z"


def test_normalize_passes_canonical_through_unchanged(app_module):
    canonical = {
        "ts": "2026-05-07T15:51:51.531565Z",
        "rule_id": "cred_shadow_read",
    }
    assert app_module._normalize_alert_ts(canonical) is canonical


def test_normalized_alert_validates_against_contract(app_module):
    from rtt.contracts import Alert

    legacy = {
        "schema_version": 1,
        "ts": "2026-05-07T15:51:51.552447+00:00Z",
        "rule_id": "sigma_8c3a2f5b",
        "rule_source": "sigma",
        "description": "System Password File Access",
        "severity": "high",
        "command": "cat /etc/shadow",
        "session_id": "11425",
        "sigma_level": "high",
    }
    # Pre-normalization: the contract rejects '+00:00'.
    with pytest.raises(Exception):
        Alert.model_validate(legacy)

    normalized = app_module._normalize_alert_ts(legacy)
    Alert.model_validate(normalized)  # must not raise
