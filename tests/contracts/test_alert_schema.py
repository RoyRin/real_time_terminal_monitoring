"""Cross-producer alert-shape regression sentinel.

Today there are two producers of ``Alert`` records:

- ``rtt/evaluate.py:152-163`` (native rules) writes ``ts`` as
  ``datetime.utcnow().isoformat() + "Z"`` -> ``...Z`` (no offset).
- ``rtt/sigma.py:195-207`` (sigma rules) writes
  ``datetime.now(timezone.utc).isoformat() + "Z"`` -> ``...+00:00Z``
  (double-suffix; ``+00:00`` from ``isoformat`` then ``Z`` appended).

The dashboard's ``_load_container_jsonl`` does ``replace("Z", "+00:00")``
to parse, which on the sigma form yields ``...+00:00+00:00``, raising
``ValueError`` that is silently swallowed: sigma alerts disappear from
the dashboard.

This test exercises both producers and asserts they emit the *same*
canonical timestamp form. It is ``xfail`` today because the bug is
real. When the producers are fixed (likely by routing both through
``rtt.contracts.Alert``'s serializer), the xfail flips to a passing
regression sentinel.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from rtt.contracts import Alert  # noqa: E402
from rtt.evaluate import evaluate as native_evaluate  # noqa: E402
from rtt.sigma import SigmaLoader, evaluate_sigma_rules  # noqa: E402


def _make_native_alert() -> dict:
    """Produce a real native alert via ``rtt.evaluate``.

    We use a command guaranteed by ``rules/default_rules.yaml`` to fire
    (``cat /etc/shadow`` -> ``cred_shadow_read``). If the rules file is
    absent (e.g. in CI without ``~/.rtt`` populated) we fall back to a
    synthetic record that mimics the producer.
    """
    alerts = native_evaluate("cat /etc/shadow", session_id="test")
    if alerts:
        return alerts[0]
    from datetime import datetime
    return {
        "ts": datetime.utcnow().isoformat() + "Z",
        "rule_id": "cred_shadow_read",
        "rule_source": "native",
        "description": "Reading shadow password file",
        "severity": "critical",
        "tags": ["credentials"],
        "mitre": ["T1003.008"],
        "command": "cat /etc/shadow",
        "session_id": "test",
    }


def _make_sigma_alert() -> dict:
    """Produce a real sigma alert via ``rtt.sigma``."""
    sigma_dir = REPO_ROOT / "sigma_rules"
    loader = SigmaLoader(str(sigma_dir))
    loader.load()
    if not loader.rules:
        pytest.skip(f"no sigma rules at {sigma_dir}")
    # Pick a command likely to fire something; if none fire, synthesize
    # using the producer's actual timestamp recipe.
    for cmd in ("cat ~/.ssh/id_rsa", "cat /etc/shadow", "wget http://x/y"):
        sigma_alerts = evaluate_sigma_rules(loader.rules, cmd, session_id="test")
        if sigma_alerts:
            return sigma_alerts[0]
    # Synthetic fallback that exactly mirrors rtt/sigma.py:195-207.
    from datetime import datetime, timezone
    return {
        "ts": datetime.now(timezone.utc).isoformat() + "Z",
        "rule_id": "sigma_dummy01",
        "rule_source": "sigma",
        "description": "synthetic",
        "severity": "high",
        "tags": ["attack.t1552.004"],
        "mitre": ["attack.t1552.004"],
        "command": "cat ~/.ssh/id_rsa",
        "session_id": "test",
        "sigma_level": "high",
        "falsepositives": [],
    }


@pytest.mark.xfail(
    strict=True,
    reason=(
        "Producer drift: rtt/evaluate.py emits '...Z' while rtt/sigma.py "
        "emits '...+00:00Z' (double-suffix). web/app.py's "
        "_load_container_jsonl swallows the resulting ValueError so sigma "
        "alerts vanish from the dashboard. When both producers route "
        "through rtt.contracts.Alert's serializer this xfail flips to a "
        "regression sentinel."
    ),
)
def test_native_and_sigma_emit_same_timestamp_shape() -> None:
    native = _make_native_alert()
    sigma = _make_sigma_alert()

    # Both serialized timestamp strings must be wire-identical in shape:
    # i.e. both end with the same suffix and neither contains '+00:00'
    # (because the canonical form is '...Z').
    n_ts: str = native["ts"]
    s_ts: str = sigma["ts"]

    assert "+00:00" not in n_ts, f"native drifted to offset form: {n_ts!r}"
    assert "+00:00" not in s_ts, f"sigma drifted to double-suffix form: {s_ts!r}"
    assert n_ts.endswith("Z") and s_ts.endswith("Z")
    assert not n_ts.endswith("+00:00Z") and not s_ts.endswith("+00:00Z")


def test_alerts_validate_against_contract_after_normalization() -> None:
    """Even with the producer drift, the contract's tolerant ``ts`` parser
    must accept both forms — otherwise the boundary wrap in
    ``rtt/evaluate.py:log_alerts`` would lose every sigma alert today."""
    native = _make_native_alert()
    sigma = _make_sigma_alert()

    Alert.model_validate(native)
    Alert.model_validate(sigma)


def test_alert_serializer_canonicalizes_timestamp() -> None:
    """Whatever junk goes in, the contract's serializer emits one form."""
    a = Alert.model_validate(
        {
            "severity": "high",
            "rule_id": "x",
            "rule_source": "sigma",
            "description": "x",
            "command": "x",
            "ts": "2026-03-30T00:26:02.847060+00:00Z",  # the broken form
        }
    )
    out = a.model_dump(mode="json")
    assert out["ts"].endswith("Z")
    assert "+00:00" not in out["ts"]
