"""Asserts that no code outside the I/O boundary packages accesses JSONL files directly.

Story 4 acceptance criterion: the grep for literal '(commands|alerts|diffs).jsonl'
in .py and .sh files must return zero matches outside rtt-sink/, rtt-ingress/, and
rtt-contracts/ (which is the canonical source of truth for path names).
"""
import subprocess
import pytest


@pytest.mark.xfail(reason="Direct JSONL access must be eliminated in Story 4")
def test_no_direct_jsonl_access():
    """grep for literal JSONL filename references outside boundary packages."""
    result = subprocess.run(
        [
            "grep",
            "-rE",
            r"(commands|alerts|diffs)\.jsonl",
            "packages",
            "services",
            "--include=*.py",
            "--include=*.sh",
        ],
        capture_output=True,
        text=True,
        cwd="/root/repos/real_time_terminal_monitoring",
    )
    lines = [
        line
        for line in result.stdout.splitlines()
        if (
            "packages/rtt-sink/" not in line
            and "packages/rtt-ingress/" not in line
            # rtt-contracts is the canonical source of truth for path names
            and "packages/rtt-contracts/" not in line
        )
    ]
    assert lines == [], (
        f"Found {len(lines)} direct JSONL accesses outside boundary packages:\n"
        + "\n".join(lines)
    )
