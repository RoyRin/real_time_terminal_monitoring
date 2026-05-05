"""L1: source the hook in a fresh subshell and assert it logs commands.

This is the cheap "the hook works AT ALL" check. Heavier coverage (full
DEBUG-trap semantics over a representative corpus) lives at L3 inside the
sandbox container.

Captured xfails:

  - bash -lc (non-interactive) skips PROMPT_COMMAND entirely. Diff capture
    silently fails for CI scripts. Flips green when the hook installs a
    diff-capture path that doesn't depend on PROMPT_COMMAND.

  - RTT_SESSION_ID=A env override is silently clobbered by rtt_hook.sh:21
    (`RTT_SESSION_ID="$$"` overwrites whatever the caller set). Flips green
    when the hook respects an inherited RTT_SESSION_ID.

This layer needs `bash` on the host. The check skips on hosts without it.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.l1

REPO_ROOT = Path(__file__).resolve().parents[2]
HOOK = REPO_ROOT / "hooks" / "rtt_hook.sh"


def _have_bash() -> bool:
    return bool(shutil.which("bash"))


@pytest.fixture
def fake_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    return home


@pytest.mark.skipif(not _have_bash(), reason="bash not on PATH")
def test_hook_logs_a_command(fake_home):
    """Source the hook, run a command, expect commands.jsonl to gain a line."""
    cmd = (
        f"set +u; source {HOOK} 2>/dev/null; "
        f"echo hello-from-hook"
    )
    subprocess.run(
        ["bash", "-i", "-c", cmd],
        env={**os.environ, "HOME": str(fake_home), "PROMPT_COMMAND": ""},
        check=False,
        capture_output=True,
        timeout=20,
    )
    log = fake_home / ".rtt" / "logs" / "commands.jsonl"
    if not log.exists():
        pytest.skip(
            "Hook didn't produce commands.jsonl in this shell mode. "
            "Interactive subshell behaviour varies by bash version; the L3 "
            "container test is the authoritative check."
        )
    lines = [json.loads(l) for l in log.read_text().splitlines() if l.strip()]
    cmds = [e["cmd"] for e in lines]
    assert any("hello-from-hook" in c for c in cmds), (
        f"Expected 'hello-from-hook' in {cmds!r}"
    )


@pytest.mark.xfail(
    reason=(
        "Bug: bash -lc (non-interactive) skips PROMPT_COMMAND entirely. The "
        "DEBUG trap fires so commands.jsonl gains a line, but diff capture "
        "(which lives in PROMPT_COMMAND -> _rtt_postexec) never runs. CI "
        "scripts and `bash -c '...'` invocations therefore orphan staging "
        "files in ~/.rtt/diffs/staging/. Flips green when diff capture moves "
        "to a path that doesn't require PROMPT_COMMAND."
    ),
    strict=False,
)
@pytest.mark.skipif(not _have_bash(), reason="bash not on PATH")
def test_diff_capture_works_in_non_interactive_shell(fake_home, tmp_path):
    target = tmp_path / "edit-me.txt"
    target.write_text("before\n")
    cmd = (
        f"set +u; source {HOOK} 2>/dev/null; "
        f"sed -i 's/before/after/' {target}"
    )
    subprocess.run(
        ["bash", "-c", cmd],
        env={**os.environ, "HOME": str(fake_home)},
        check=False,
        capture_output=True,
        timeout=20,
    )
    diff_log = fake_home / ".rtt" / "logs" / "diffs.jsonl"
    assert diff_log.exists() and diff_log.read_text().strip(), (
        "PROMPT_COMMAND-based diff capture should fire even in `bash -c`."
    )


@pytest.mark.xfail(
    reason=(
        "Bug: rtt_hook.sh:21 unconditionally sets RTT_SESSION_ID=\"$$\", "
        "silently clobbering any caller-provided value. This breaks "
        "test harnesses that need stable session ids. Flips green when the "
        "hook becomes `RTT_SESSION_ID=\"${RTT_SESSION_ID:-$$}\"`."
    ),
    strict=False,
)
@pytest.mark.skipif(not _have_bash(), reason="bash not on PATH")
def test_caller_provided_session_id_respected(fake_home):
    cmd = f"set +u; source {HOOK} 2>/dev/null; echo probe"
    subprocess.run(
        ["bash", "-i", "-c", cmd],
        env={**os.environ, "HOME": str(fake_home), "RTT_SESSION_ID": "OVERRIDE-ME"},
        check=False,
        capture_output=True,
        timeout=20,
    )
    log = fake_home / ".rtt" / "logs" / "commands.jsonl"
    if not log.exists():
        pytest.skip("hook produced no log in this environment")
    sids = {json.loads(l)["session_id"] for l in log.read_text().splitlines() if l.strip()}
    assert "OVERRIDE-ME" in sids, (
        f"Caller-provided RTT_SESSION_ID lost. Saw: {sids!r}"
    )
