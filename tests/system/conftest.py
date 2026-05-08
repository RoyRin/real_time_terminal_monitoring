"""Pytest configuration for system-level BPF ingress tests.

These tests require a provisioned sandbox VM running the rtt-bpf-agent. They
are skipped by default unless either:
  - A sandbox is auto-provisioned (default: requires duoidal toolchain), or
  - --sandbox-ip is passed to provide a pre-existing sandbox.

Three-layer teardown strategy
------------------------------
Layer 1 (primary):   pytest yield-fixture cleanup — deprovisions via
                     ``duoidal sandbox deprovision`` after the test
                     session completes normally.

Layer 2 (failsafe):  atexit handler + SIGINT/SIGTERM signal handlers that read
                     /tmp/rtt-bpf-active-sandboxes.txt and deprovision any
                     sandbox listed there. Covers crashes, KeyboardInterrupt,
                     and SIGTERM from CI.

Layer 3 (out-of-band): See tools/reap-stale-bpf-sandboxes.sh — a nightly
                       cron script that finds and deprovisions any
                       ``rtt-bpf-test-*`` sandbox older than 1 hour.
"""

from __future__ import annotations

import atexit
import os
import pathlib
import re
import signal
import subprocess
import time

import pytest

# Sentinel file tracks sandbox names so Layer 2 cleanup can find them
# even if the process is interrupted.
SENTINEL = pathlib.Path("/tmp/rtt-bpf-active-sandboxes.txt")

# duoidal binary — use directly (NOT via pnpm exec, which fails in this env)
DUOIDAL = "duoidal"


def _parse_sandbox_ip(status_output: str) -> str | None:
    """Parse the IP address from ``duoidal sandbox status`` text output.

    The output looks like::

        Sandbox: <uuid>
          Server name: <name>
          Status:      active
          IP:          1.2.3.4
          Provisioned: ...
          Key path:    ...

    Returns the IP string, or None if not yet assigned.
    """
    match = re.search(r"IP:\s+([\d.]+)", status_output)
    if match:
        return match.group(1)
    return None


# ---------------------------------------------------------------------------
# Layer 2: atexit + signal handlers
# ---------------------------------------------------------------------------

def _cleanup_sandboxes() -> None:
    """Deprovision every sandbox listed in the sentinel file."""
    if SENTINEL.exists():
        names = [n.strip() for n in SENTINEL.read_text().splitlines() if n.strip()]
        for name in names:
            subprocess.run(
                [DUOIDAL, "sandbox", "deprovision", "--name", name],
                check=False,
                capture_output=True,
            )
        SENTINEL.unlink(missing_ok=True)


atexit.register(_cleanup_sandboxes)

for _sig in (signal.SIGINT, signal.SIGTERM):
    signal.signal(_sig, lambda s, f: (_cleanup_sandboxes(), exit(0)))


# ---------------------------------------------------------------------------
# pytest option registration
# ---------------------------------------------------------------------------

def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--sandbox-ip",
        action="store",
        default=None,
        help="Use an existing sandbox IP instead of provisioning a new one.",
    )


# ---------------------------------------------------------------------------
# Layer 1: session-scoped fixture
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def sandbox_ip(request: pytest.FixtureRequest):
    """Provide the IP of a sandbox running the rtt-bpf-agent.

    If --sandbox-ip is given, yields it directly (manual injection, no
    provisioning/deprovisioning is performed).

    Otherwise, provisions a fresh sandbox via duoidal, registers it in
    the sentinel file for Layer-2 cleanup, yields the IP, and deprovisions
    in the finally block (Layer 1).

    Layer 3 reference: tools/reap-stale-bpf-sandboxes.sh — run nightly to
    clean up any rtt-bpf-test-* sandboxes that were orphaned by crashes.
    """
    manual_ip = request.config.getoption("--sandbox-ip")
    if manual_ip:
        yield manual_ip
        return

    name = f"rtt-bpf-test-{os.getpid()}-{int(time.time())}"

    # Register in sentinel BEFORE provisioning so Layer 2 can clean up even
    # if provisioning hangs or the process is killed mid-flight.
    SENTINEL.touch()
    existing = SENTINEL.read_text()
    SENTINEL.write_text(existing + name + "\n")

    ip = None
    try:
        try:
            prov = subprocess.run(
                [DUOIDAL, "sandbox", "provision", "--name", name],
                capture_output=True,
                text=True,
                timeout=600,  # 10-minute hard cap; Hetzner VMs normally start in <2 min
            )
        except subprocess.TimeoutExpired:
            pytest.skip(
                "Sandbox provisioning timed out after 600s (Hetzner VM never became active). "
                "Pass --sandbox-ip to use an existing sandbox."
            )
        if prov.returncode != 0:
            pytest.skip(
                f"Sandbox provisioning unavailable (duoidal returned {prov.returncode}). "
                f"stderr: {prov.stderr[:300]}. "
                "Pass --sandbox-ip to use an existing sandbox."
            )

        # duoidal provision waits for server to become active and exits 0.
        # Parse IP from text output — ``duoidal sandbox status`` has no --json flag.
        status_result = subprocess.run(
            [DUOIDAL, "sandbox", "status", "--name", name],
            capture_output=True,
            text=True,
        )
        ip = _parse_sandbox_ip(status_result.stdout)

        if not ip:
            # Brief retry: status may lag provision completion by a few seconds.
            for _ in range(12):
                time.sleep(5)
                status_result = subprocess.run(
                    [DUOIDAL, "sandbox", "status", "--name", name],
                    capture_output=True,
                    text=True,
                )
                ip = _parse_sandbox_ip(status_result.stdout)
                if ip:
                    break

        if not ip:
            pytest.skip(
                f"Sandbox provisioned but IP not assigned after 60 s. "
                f"Status: {status_result.stdout[:300]}"
            )

        yield ip

    finally:
        # Layer 1: immediate teardown
        subprocess.run(
            [DUOIDAL, "sandbox", "deprovision", "--name", name],
            check=False,
        )
        # Remove this name from the sentinel so Layer 2 won't double-deprovision.
        if SENTINEL.exists():
            remaining = [
                line
                for line in SENTINEL.read_text().splitlines()
                if line.strip() and line.strip() != name
            ]
            if remaining:
                SENTINEL.write_text("\n".join(remaining) + "\n")
            else:
                SENTINEL.unlink(missing_ok=True)
