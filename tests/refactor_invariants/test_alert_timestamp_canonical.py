"""Refactor invariant: every alert timestamp must be a single canonical
ISO-8601 form.

Today there is provable drift:

  - Native rules emit `datetime.utcnow().isoformat() + "Z"` -> "...Z".
  - Sigma rules emit timestamps that pass through
    `datetime.now(timezone.utc).isoformat()` and end up as `...+00:00Z`.
  - web/app.py:_load_container_jsonl tries to normalise via
    `replace("Z", "+00:00")`, which when the input already contains
    `+00:00` produces `+00:00+00:00`, raises ValueError on parse, and
    silently swallows it (the line is dropped from the dashboard).

This test pins the invariant that all alert timestamps round-trip through
`datetime.fromisoformat(...)` cleanly. Captured as xfail today.
"""

from __future__ import annotations

import importlib
import os
import shutil
from datetime import datetime
from pathlib import Path

import pytest

pytestmark = pytest.mark.refactor_invariant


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


def _is_canonical(ts: str) -> bool:
    """Return True iff ts is a single, valid ISO-8601 instant.

    Accepted forms:
      - "...Z"                         (native style)
      - "...+00:00"                    (timezone-aware ISO style)
    REJECTED:
      - "...+00:00Z"                   (the sigma drift bug)
      - "...+00:00+00:00"              (double-replace bug in web/app.py)
    """
    if "+00:00Z" in ts:
        return False
    if ts.count("+00:00") > 1:
        return False
    # Round-trip through fromisoformat with a Z->+00:00 replace ONLY if Z is
    # the trailing char.
    candidate = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    try:
        datetime.fromisoformat(candidate)
    except ValueError:
        return False
    return True


@pytest.mark.xfail(
    reason=(
        "Drift: sigma alerts emit `...+00:00Z` (e.g. "
        "`2026-05-05T13:39:19.154727+00:00Z`). web/app.py compounds it via "
        "`replace('Z', '+00:00')` => `+00:00+00:00`, which raises ValueError "
        "on fromisoformat and is silently swallowed. Flips green when "
        "rtt.sigma emits a canonical timestamp (either both `Z` or both "
        "`+00:00`, never mixed) AND web/app.py drops the unconditional "
        "string-replace."
    ),
    strict=False,
)
def test_all_alert_timestamps_canonical(evaluator):
    # Trigger a command that fires both native AND sigma rules.
    alerts = evaluator.evaluate("cat /etc/shadow > /dev/null", session_id="canon")
    bad = [(a.get("rule_id"), a.get("ts")) for a in alerts if not _is_canonical(a.get("ts", ""))]
    assert not bad, (
        "Non-canonical timestamps emitted by evaluate():\n  "
        + "\n  ".join(f"{rid}: {ts!r}" for rid, ts in bad)
    )
