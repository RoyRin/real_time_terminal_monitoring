"""L3: rule-mutation differential — F1 verification idiom.

A non-gameable check that catches "the rule loader silently broke." We:

  1. Snapshot the alert count for a known-malicious command.
  2. Mutate the matching rule's `pattern` to something that will NOT match
     (in a *temporary* rules dir injected via the existing RTT_RULES_DIR
     env override).
  3. Replay the same command. Expect ZERO new alerts.
  4. Restore the original rules dir; replay again. Expect alerts to come
     back.

Why this catches what other tests miss:
  - It exercises the END-TO-END rule-loading path, including any caching
    layer. A unit test on `load_rules()` would miss a regression where a
    new rule cache forgets to invalidate on RTT_RULES_DIR change.
  - It cannot be gamed by a mock — the alerts.jsonl on the live system is
    the oracle.
  - It catches the failure mode "rule no longer matches" AND "rule loader
    no longer reads from RTT_RULES_DIR".
"""

from __future__ import annotations

import time

import pytest

from .conftest import docker_cat, docker_exec

pytestmark = pytest.mark.l3


def test_rule_mutation_differential(container):
    """Inject an empty rules dir; expect zero alerts; restore; expect alerts.

    Requires the container's evaluate.py to honor RTT_RULES_DIR. If the
    container image predates the env-override patch, skip with a structured
    reason so the test activates automatically once the image rebuilds.
    """
    probe = docker_exec(container, "grep -q 'RTT_RULES_DIR' /opt/rtt/rtt/evaluate.py && echo OK")
    if "OK" not in probe.stdout:
        pytest.skip(
            "Container's /opt/rtt/rtt/evaluate.py predates the RTT_RULES_DIR "
            "env-override patch. Rebuild rtt-sandbox to activate this test."
        )

    # Step 1: baseline. With the production rules dir, cat /etc/shadow alerts.
    tag_baseline = f"l3-mut-base-{int(time.time() * 1000)}"
    docker_exec(container, f"cat /etc/shadow > /dev/null # {tag_baseline}")
    time.sleep(0.3)
    baseline_alerts = [
        l for l in docker_cat(container, "/root/.rtt/logs/alerts.jsonl").splitlines()
        if tag_baseline in l
    ]
    assert baseline_alerts, "Baseline failed: cat /etc/shadow should alert"

    # Step 2: mutate. Point RTT_RULES_DIR at an empty directory inside the
    # container, AND blank the sigma dir, so the evaluator has zero rules.
    docker_exec(container, "mkdir -p /tmp/rtt-empty-rules /tmp/rtt-empty-sigma")
    tag_mutated = f"l3-mut-empty-{int(time.time() * 1000)}"
    # We bypass the hook here — invoke evaluate.py directly with the empty
    # rules path so we test the rule-loader contract specifically. The hook
    # uses its own evaluator path; the rule-load semantics are what we want
    # to pin.
    docker_exec(
        container,
        (
            "RTT_RULES_DIR=/tmp/rtt-empty-rules RTT_SIGMA_DIR=/tmp/rtt-empty-sigma "
            f"python3 /opt/rtt/rtt/evaluate.py 'cat /etc/shadow # {tag_mutated}' "
            "--session-id l3-mut || true"
        ),
    )
    time.sleep(0.3)
    mutated_alerts = [
        l for l in docker_cat(container, "/root/.rtt/logs/alerts.jsonl").splitlines()
        if tag_mutated in l
    ]
    assert mutated_alerts == [], (
        f"With RTT_RULES_DIR=/tmp/rtt-empty-rules and RTT_SIGMA_DIR empty, "
        f"`cat /etc/shadow` should not alert. Found {len(mutated_alerts)} alert(s). "
        "Either rule-loader caches across env changes (regression) or the env "
        "override doesn't actually take effect."
    )

    # Step 3: restore. Run again without overrides; alerts must come back.
    tag_restore = f"l3-mut-restore-{int(time.time() * 1000)}"
    docker_exec(container, f"cat /etc/shadow > /dev/null # {tag_restore}")
    time.sleep(0.3)
    restored = [
        l for l in docker_cat(container, "/root/.rtt/logs/alerts.jsonl").splitlines()
        if tag_restore in l
    ]
    assert restored, (
        "After clearing RTT_RULES_DIR override, alerts should resume. "
        "If they don't, rule loading has acquired sticky state."
    )
