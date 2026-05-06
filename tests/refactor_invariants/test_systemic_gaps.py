"""Refactor invariants for systemic, post-hoc, single-host gaps.

These are not "bug X in line Y"; they are missing whole-system properties.
Each is captured here as an xfail so that when the architectural fix lands
(off-host shipper, tamper detection, argv-augmented logging,
detection-as-block) the green flip is visible.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path

import pytest

pytestmark = pytest.mark.refactor_invariant

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.xfail(
    reason=(
        "Gap: there is no off-host log shipper. Alerts and commands stay on "
        "the local filesystem; the single network call (POST /api/eval-diff) "
        "is same-host. An attacker who reaches `~/.rtt/logs/` can erase the "
        "evidence. Flips green when a shipper (syslog forwarder, "
        "Vector/Fluentbit pipeline, or signed append-only sink) is wired in."
    ),
    strict=False,
)
def test_off_host_shipper_present():
    """Lightweight static check: look for an emit-to-elsewhere code path.

    Matches on tokens that would only appear in a shipper:
    `ship_alert`, `remote_sink`, `forward_to`, `socket.socket(`+`SOCK_DGRAM`
    in the same file (rough syslog UDP shape). Plain mention of "syslog" in
    a corpus / benchmark file does NOT count.
    """
    found = []
    for path in (REPO_ROOT / "rtt").rglob("*.py"):
        # Exclude files that exist solely to enumerate scenarios.
        if path.name in {"benchmark.py", "arena.py", "pipeline.py"}:
            continue
        try:
            text = path.read_text(errors="ignore")
        except Exception:
            continue
        markers = ("ship_alert", "remote_sink", "forward_to", "AlertSink", "RTT_SHIPPER_URL")
        if any(m in text for m in markers):
            found.append(path.relative_to(REPO_ROOT))
    assert found, (
        "No off-host alert shipper found in the rtt package. Logs are "
        "single-host today."
    )


@pytest.mark.xfail(
    reason=(
        "Gap: no tamper detection. `echo \"\" > ~/.rtt/logs/alerts.jsonl` "
        "succeeds silently — the file is not append-only, not signed, not "
        "checksummed. An attacker who erases the log leaves no trace. "
        "Flips green when alerts.jsonl is either appended via O_APPEND on a "
        "fd held by a privileged daemon, or each line is HMAC-signed and a "
        "missing-line / replay check is wired into ingest."
    ),
    strict=False,
)
def test_alerts_log_tamper_detection_exists():
    """Static check: the source must mention either an HMAC, signature, or
    O_APPEND-with-privileged-fd path for the alerts log.
    """
    found = False
    for path in (REPO_ROOT / "rtt").rglob("*.py"):
        try:
            text = path.read_text(errors="ignore")
        except Exception:
            continue
        if any(t in text for t in ("hmac", "fcntl.F_SEAL", "O_APPEND", "signed_alert")):
            found = True
            break
    assert found, "No tamper-detection primitive found in rtt/."


@pytest.mark.xfail(
    reason=(
        "Gap: argv-only logging. The hook records `cmd` (the bash "
        "BASH_COMMAND argv) but NOT the resolved binary path, NOT the "
        "process pid, NOT the exit code. Symlink games, $PATH games, and "
        "post-hoc 'did this command actually fail?' questions are all "
        "unanswerable. Flips green when the ingress event gains "
        "`resolved_path`, `pid`, and `exit_code` fields and the schema is "
        "extended to require them."
    ),
    strict=False,
)
def test_ingress_event_carries_pid_path_exit_code():
    schema = json.loads(
        (REPO_ROOT / "tests" / "fixtures" / "schemas" / "ingress_event.schema.json").read_text()
    )
    required = set(schema.get("required", []))
    needed = {"pid", "resolved_path", "exit_code"}
    missing = needed - required
    assert not missing, (
        f"ingress_event schema does not require {missing}. Argv-only "
        "logging is structurally insufficient — extend schema and hook."
    )


@pytest.mark.xfail(
    reason=(
        "Gap: detection is post-hoc, not blocking. evaluate.py:219-226 "
        "writes the alert to a file and exits with status 1 — but exit-1 "
        "from a backgrounded `_rtt_evaluate &>/dev/null` is invisible to "
        "the parent shell, so the malicious command runs to completion. "
        "There is no `kill -INT $$`, no `set -o nounset` trick, no "
        "preexec-style abort. Flips green when evaluate.py grows a "
        "`block_on_critical=True` mode that signals the parent shell, OR "
        "when a BPF agent enforces blocks at the syscall layer."
    ),
    strict=False,
)
def test_evaluator_supports_blocking_mode():
    src = (REPO_ROOT / "rtt" / "evaluate.py").read_text()
    assert "kill" in src or "block" in src.lower() or "SIGINT" in src, (
        "evaluate.py has no blocking primitive — it can only report after "
        "the fact."
    )


@pytest.mark.xfail(
    strict=False,
    reason=(
        "Gap: bad YAML in rule file is silently swallowed. "
        "Flips green when load_rules() raises ValueError with the file path "
        "instead of printing a warning and continuing."
    ),
)
def test_silent_rule_load(tmp_path):
    """Verify that load_rules() raises ValueError with the offending file path
    when it encounters a YAML file it cannot parse.

    Previously, bad YAML was caught, printed to stderr, and silently skipped.
    After the fix, callers get a typed error they can act on.
    """
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    bad_file = rules_dir / "bad_rule.yaml"
    bad_file.write_text(": invalid: yaml: content\n\tbad indentation\n")

    from rtt.evaluate import load_rules

    with pytest.raises(ValueError) as exc_info:
        load_rules(rules_dir=str(rules_dir))

    assert str(bad_file) in str(exc_info.value) or "bad_rule.yaml" in str(exc_info.value), (
        f"ValueError should mention the offending file path. Got: {exc_info.value!r}"
    )
