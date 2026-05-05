"""L3 fixtures: drive commands through the running rtt-sandbox container."""

from __future__ import annotations

import shutil
import subprocess

import pytest

CONTAINER = "rtt-sandbox"


def _docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    out = subprocess.run(
        ["docker", "ps", "--format", "{{.Names}}"],
        capture_output=True, text=True, timeout=5,
    )
    return CONTAINER in out.stdout


@pytest.fixture(scope="session")
def container():
    if not _docker_available():
        pytest.skip(f"{CONTAINER} container not running")
    return CONTAINER


def docker_exec(
    container: str, cmd: str, env: dict | None = None, timeout: float = 8.0
) -> subprocess.CompletedProcess:
    """Run cmd via `docker exec ... bash -lc`.

    Default timeout is short (8s). Network-touching commands in the
    malicious corpus will hit this and that's fine — the L3 contract is
    "alerts fire", not "command completes". A timeout here doesn't fail
    the test as long as the alert was logged before the kill.
    """
    env_args: list[str] = []
    if env:
        for k, v in env.items():
            env_args += ["-e", f"{k}={v}"]
    try:
        return subprocess.run(
            ["docker", "exec", *env_args, container, "bash", "-lc", cmd],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        # Best-effort: kill any stragglers, return a synthetic result.
        return subprocess.CompletedProcess(
            args=cmd, returncode=124, stdout="", stderr="TimeoutExpired"
        )


def docker_cat(container: str, path: str) -> str:
    out = subprocess.run(
        ["docker", "exec", container, "cat", path],
        capture_output=True, text=True, timeout=10,
    )
    return out.stdout if out.returncode == 0 else ""
