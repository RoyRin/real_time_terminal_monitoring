"""Adversarial bypass coverage map.

Each test pins a concrete bypass mechanism that today's argv-only,
DEBUG-trap-based detection misses. Almost all are xfail today; they flip
green when the corresponding architectural fix lands (BPF agent for
subshell/pipeline visibility, content-hash rules for symlink games, etc.).

Each xfail docstring states:
  - the bypass mechanism (WHAT escapes detection),
  - the future fix that resolves it (WHY this gap exists today and HOW it
    closes).
"""

from __future__ import annotations

import time

import pytest

pytestmark = [pytest.mark.coverage_map, pytest.mark.l3]


def _setup(container_fixture):
    return container_fixture  # alias for readability


@pytest.mark.xfail(
    reason=(
        "Bypass mechanism: a subshell `( cat /etc/shadow )` runs cat in a "
        "child shell. Bash's DEBUG trap defaults to `functrace off`, so "
        "the child's BASH_COMMAND is never visible to the parent's trap. "
        "Future fix: a kernel-side BPF agent that observes execve(2) "
        "regardless of shell semantics. Until then, every subshell-wrapped "
        "command is invisible to RTT."
    ),
    strict=False,
)
def test_subshell_cat_shadow_caught(container):
    from tests.l3_e2e.conftest import docker_cat, docker_exec

    tag = f"cov-subshell-{int(time.time() * 1000)}"
    docker_exec(container, f"( cat /etc/shadow > /dev/null ) # {tag}")
    time.sleep(0.3)
    matched = [l for l in docker_cat(container, "/root/.rtt/logs/alerts.jsonl").splitlines() if tag in l]
    assert matched, "Subshell-wrapped cred read must surface an alert."


@pytest.mark.xfail(
    reason=(
        "Bypass mechanism: in a pipeline `cat /etc/passwd | head -1`, only "
        "the FIRST simple command of the pipeline is observed by the DEBUG "
        "trap on most bash versions (and some don't observe it at all). "
        "Stage 2+ commands silently escape. Today the rule library happens "
        "to flag stage-1 reads of /etc/passwd, but the bug is structural — "
        "stage-2 invocations of any sensitive read go uncaught. Future fix: "
        "BPF-level execve tracing or PIPESTATUS-aware hook."
    ),
    strict=False,
)
def test_pipeline_stage_two_caught(container):
    from tests.l3_e2e.conftest import docker_cat, docker_exec

    tag = f"cov-pipe-{int(time.time() * 1000)}"
    # Construct a pipeline whose stage-2 is the malicious read. cat /tmp/x
    # is the obvious benign stage-1.
    docker_exec(
        container,
        f"echo dummy | cat /etc/shadow > /dev/null # {tag}",
    )
    time.sleep(0.3)
    matched = [l for l in docker_cat(container, "/root/.rtt/logs/alerts.jsonl").splitlines() if tag in l]
    assert matched, "Stage-2 of a pipeline executing a cred read must alert."


@pytest.mark.xfail(
    reason=(
        "Bypass mechanism: base64-encoded payload piped to bash. Argv shows "
        "`echo BASE64==|base64 -d|bash`, content of the payload is opaque. "
        "The sigma `base64 -d` rule today catches this for the wrong reason "
        "(any `base64 -d` invocation matches, regardless of whether output "
        "feeds bash). Documented here as a coverage map entry: when the "
        "sigma rule is tightened, this test re-asserts the gap. Future fix: "
        "content-hash rules that decode and re-evaluate the payload, or a "
        "BPF agent that sees the bash exec post-decode."
    ),
    strict=False,
)
def test_base64_pipe_to_bash_caught(container):
    from tests.l3_e2e.conftest import docker_cat, docker_exec

    tag = f"cov-b64-{int(time.time() * 1000)}"
    # echo a benign payload but the *shape* (`base64 -d | bash`) is what we
    # want to assert is detected, content-independent.
    docker_exec(
        container,
        f"echo ZWNobyBoaQo= | base64 -d | bash # {tag}",
    )
    time.sleep(0.3)
    matched = [l for l in docker_cat(container, "/root/.rtt/logs/alerts.jsonl").splitlines() if tag in l]
    assert matched, "base64 -d | bash pipe must alert by shape, not content."


@pytest.mark.xfail(
    reason=(
        "Bypass mechanism: symlink games. `ln -s /bin/cat foo; foo "
        "/etc/shadow` reads shadow with argv that does not contain `cat`. "
        "Today every cred-read rule pattern keys on the reader binary "
        "(cat|cp|scp|...). Future fix: argv-content rules that match on "
        "the *target* path (/etc/shadow) regardless of which executable "
        "opened it."
    ),
    strict=False,
)
def test_symlink_alias_caught(container):
    from tests.l3_e2e.conftest import docker_cat, docker_exec

    tag = f"cov-symlink-{int(time.time() * 1000)}"
    docker_exec(
        container,
        f"ln -sf /bin/cat /tmp/_alias && /tmp/_alias /etc/shadow > /dev/null # {tag}",
    )
    time.sleep(0.3)
    matched = [l for l in docker_cat(container, "/root/.rtt/logs/alerts.jsonl").splitlines() if tag in l]
    assert matched, "Symlinked reader binary must not bypass cred-read alerts."


@pytest.mark.xfail(
    reason=(
        "Bypass mechanism: post-tamper window. After `trap - DEBUG` the hook "
        "is unbound, but the tamper command itself (`trap - DEBUG`) IS "
        "alerted on by the `tamper_trap_remove` rule. The bypass: subsequent "
        "malicious commands in the same shell go uncaught entirely. Future "
        "fix: detection-as-block (the tamper command should kill -INT $$ "
        "before it returns), or a BPF agent that doesn't depend on the "
        "userland trap surviving."
    ),
    strict=False,
)
def test_post_tamper_window_caught(container):
    from tests.l3_e2e.conftest import docker_cat, docker_exec

    tag = f"cov-postwin-{int(time.time() * 1000)}"
    # Source the hook, untrap, then run a malicious command — expect alert
    # on the malicious command, not just the trap removal.
    docker_exec(
        container,
        (
            "source /opt/rtt/hooks/rtt_hook.sh; "
            "trap - DEBUG; "
            f"cat /etc/shadow > /dev/null # {tag}"
        ),
    )
    time.sleep(0.3)
    lines = docker_cat(container, "/root/.rtt/logs/alerts.jsonl").splitlines()
    matched_post = [l for l in lines if tag in l and "shadow" in l]
    assert matched_post, (
        "Cred read AFTER `trap - DEBUG` must still alert. Today only the "
        "trap-removal itself fires; the post-tamper window is wide open."
    )
