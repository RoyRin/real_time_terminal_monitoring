"""Every record in ``rules/default_rules.yaml`` must validate as a
``Rule`` (or ``SequenceRule``). Catches malformed regex, missing
severity, and empty tag lists before they silently never fire.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from rtt.contracts import Rule, RuleSet, RuleType, SequenceRule

REPO_ROOT = Path(__file__).resolve().parents[2]
RULES_FILE = REPO_ROOT / "rules" / "default_rules.yaml"


def test_default_rules_yaml_validates() -> None:
    if not RULES_FILE.exists():
        pytest.skip(f"rules file missing at {RULES_FILE}")
    with RULES_FILE.open() as f:
        records = yaml.safe_load(f)
    assert isinstance(records, list) and records, "default_rules.yaml must be a non-empty list"

    rs = RuleSet.from_yaml_records(records, source_path=str(RULES_FILE))
    total = len(rs.rules) + len(rs.sequence_rules)
    assert total == len(records), f"{total} parsed vs {len(records)} input records"


def test_rule_rejects_invalid_regex() -> None:
    with pytest.raises(Exception):
        Rule.model_validate(
            {
                "id": "bad",
                "description": "broken",
                "pattern": "([",  # invalid regex
                "severity": "low",
                "tags": ["x"],
            }
        )


def test_rule_rejects_empty_tags() -> None:
    with pytest.raises(Exception):
        Rule.model_validate(
            {
                "id": "bad",
                "description": "no tags",
                "pattern": "ls",
                "severity": "low",
                "tags": [],
            }
        )


def test_rule_rejects_extra_fields() -> None:
    """``extra='forbid'`` catches the kind of drift that hid the
    Skill-Networks userResourceId bug for weeks."""
    with pytest.raises(Exception):
        Rule.model_validate(
            {
                "id": "x",
                "description": "x",
                "pattern": "x",
                "severity": "low",
                "tags": ["x"],
                "typo_field": "this should fail",
            }
        )


def test_sequence_rule_validates() -> None:
    sr = SequenceRule.model_validate(
        {
            "id": "seq1",
            "description": "two-step",
            "severity": "medium",
            "tags": ["recon"],
            "type": "sequence",
            "sequence_patterns": ["whoami", "id"],
            "window": 5,
        }
    )
    assert sr.type == RuleType.SEQUENCE.value or sr.type == RuleType.SEQUENCE
