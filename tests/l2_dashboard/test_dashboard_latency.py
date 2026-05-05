"""L2: end-to-end latency from command -> alert on /ws/events.

Probe budget was median 117ms; we assert < 500ms to leave headroom for slow
CI runners.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import time

import pytest

pytestmark = pytest.mark.l2

websockets = pytest.importorskip("websockets")


def _docker_exec(container: str, cmd: str) -> None:
    subprocess.run(
        ["docker", "exec", container, "bash", "-lc", cmd],
        check=False, capture_output=True, timeout=15,
    )


def test_command_to_alert_under_500ms(dashboard_url, docker_sandbox):
    async def _scenario():
        ws_url = dashboard_url.replace("http://", "ws://") + "/ws/events"
        async with websockets.connect(ws_url, open_timeout=5) as ws:
            # Drain any startup messages.
            await asyncio.sleep(0.2)

            tag = f"rtt-l2-{int(time.time() * 1000)}"
            cmd = f"cat /etc/shadow > /dev/null # {tag}"
            t0 = time.monotonic()
            _docker_exec(docker_sandbox, cmd)

            deadline = t0 + 5.0  # generous outer bound
            saw = None
            while time.monotonic() < deadline:
                try:
                    msg = await asyncio.wait_for(ws.recv(), timeout=deadline - time.monotonic())
                except (asyncio.TimeoutError, websockets.ConnectionClosed):
                    break
                try:
                    data = json.loads(msg)
                except json.JSONDecodeError:
                    continue
                payload = data.get("data", {})
                if tag in json.dumps(payload):
                    saw = time.monotonic() - t0
                    break

            assert saw is not None, f"Alert for tag {tag} never reached /ws/events within 5s"
            assert saw < 0.5, f"E2E alert latency {saw*1000:.0f}ms exceeds 500ms budget"

    asyncio.run(_scenario())
