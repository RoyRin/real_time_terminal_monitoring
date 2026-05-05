"""L0: `exclude_patterns` must actually suppress matches at runtime.

The evaluator code reads exclude_patterns (rtt/evaluate.py:81), so on the
native path the wiring is intact. But default_rules.yaml ships zero
exclude_patterns entries — the field is dead-by-omission, not dead-by-code.
This test pins both:

  - the native code path honors exclude_patterns when present, AND
  - the user-facing claim ("exclude_patterns can suppress FPs") is true on a
    rule shipped in default_rules.yaml. Currently false: no shipped rule uses
    exclude_patterns. Captured as xfail.
"""

from __future__ import annotations

import importlib
import os
import shutil
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.l0


def _isolated(tmp_path, monkeypatch, rules_yaml: str):
    fake = tmp_path / "rtt_home"
    (fake / "logs").mkdir(parents=True)
    (fake / "rules").mkdir(parents=True)
    (fake / "sigma_rules").mkdir(parents=True)
    (fake / "rules" / "test_rules.yaml").write_text(rules_yaml)

    monkeypatch.setenv("RTT_RULES_DIR", str(fake / "rules"))
    monkeypatch.setenv("RTT_SIGMA_DIR", str(fake / "sigma_rules"))
    monkeypatch.setenv("RTT_LOGS_DIR", str(fake / "logs"))

    import rtt.evaluate as ev

    importlib.reload(ev)
    return ev


def test_exclude_pattern_suppresses_match(tmp_path, monkeypatch):
    rules = """
- id: test_match_passwd
  description: matches /etc/passwd
  pattern: "cat\\\\s+/etc/passwd"
  severity: low
  exclude_patterns:
    - "head\\\\s+-1"
"""
    ev = _isolated(tmp_path, monkeypatch, rules)
    # Direct match should fire.
    assert any(a["rule_id"] == "test_match_passwd" for a in ev.evaluate("cat /etc/passwd"))
    # exclude_patterns should suppress.
    suppressed = ev.evaluate("cat /etc/passwd | head -1")
    assert not any(
        a["rule_id"] == "test_match_passwd" for a in suppressed
    ), "exclude_patterns should suppress the alert"


@pytest.mark.xfail(
    reason=(
        "Drift: rules/default_rules.yaml ships ZERO exclude_patterns entries. "
        "The field is documented in the rule schema but never used by any "
        "shipped rule. Flips green when the FP-from-arena flow lands an "
        "exclude_patterns entry on at least one default rule."
    ),
    strict=False,
)
def test_default_rules_use_exclude_patterns(rules_dir):
    with (rules_dir / "default_rules.yaml").open() as f:
        loaded = yaml.safe_load(f)
    assert any("exclude_patterns" in r for r in loaded), (
        "No rule in default_rules.yaml ships an exclude_patterns entry — the "
        "field is dead-by-omission."
    )
