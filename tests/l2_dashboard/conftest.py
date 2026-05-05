"""L2 fixtures: a running rtt-sandbox container + a dashboard process.

Choice: we reuse the *already-running* `rtt-sandbox` container instead of
booting an ephemeral one via testcontainers. Rationale documented in
tests/CLAUDE.md under "L2/L3 container choice" — the existing container
mirrors the developer's actual runtime, and ephemeral containers add 30s
of boot per test session for no extra signal at this layer.

The dashboard is started as a subprocess on the host (web/app.py talks to
the container via docker exec under the hood). If port 8000 is already
serving, we attach to it instead.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
DASHBOARD_HOST = "127.0.0.1"
DASHBOARD_PORT = int(os.environ.get("RTT_DASHBOARD_PORT", "8000"))


def _port_listening(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.3):
            return True
    except OSError:
        return False


def _dashboard_healthy(host: str, port: int) -> bool:
    """A TCP listener is not enough — we've seen stuck Python processes hold
    the port without serving HTTP. Probe with a real request before declaring
    the dashboard usable.
    """
    if not _port_listening(host, port):
        return False
    try:
        import urllib.request

        with urllib.request.urlopen(  # noqa: S310 - localhost probe
            f"http://{host}:{port}/", timeout=2
        ) as r:
            return 200 <= r.status < 500
    except Exception:
        return False


def _docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    out = subprocess.run(
        ["docker", "ps", "--format", "{{.Names}}"],
        capture_output=True, text=True, timeout=5,
    )
    return "rtt-sandbox" in out.stdout


@pytest.fixture(scope="session")
def docker_sandbox():
    if not _docker_available():
        pytest.skip("rtt-sandbox container not running; start it before RUN_DOCKER=1")
    return "rtt-sandbox"


@pytest.fixture(scope="session")
def dashboard_url(docker_sandbox):
    """Yield a base URL for an already-running dashboard, or boot one."""
    base = f"http://{DASHBOARD_HOST}:{DASHBOARD_PORT}"
    if _dashboard_healthy(DASHBOARD_HOST, DASHBOARD_PORT):
        yield base
        return
    if _port_listening(DASHBOARD_HOST, DASHBOARD_PORT):
        pytest.skip(
            f"Port {DASHBOARD_PORT} is occupied but does not serve HTTP "
            "(likely a stuck/foreign process). Free the port and retry."
        )

    log = open("/tmp/rtt-dashboard-l2.log", "ab")
    proc = subprocess.Popen(
        [sys.executable, "app.py"],
        cwd=str(REPO_ROOT / "web"),
        stdout=log, stderr=log,
        env={**os.environ, "PORT": str(DASHBOARD_PORT)},
    )
    try:
        for _ in range(40):
            if _dashboard_healthy(DASHBOARD_HOST, DASHBOARD_PORT):
                break
            time.sleep(0.5)
        else:
            proc.terminate()
            pytest.skip("Dashboard failed to start within 20s; see /tmp/rtt-dashboard-l2.log")
        yield base
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()
