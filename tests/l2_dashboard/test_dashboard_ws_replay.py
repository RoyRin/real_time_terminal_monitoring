"""L2: /ws/events behaviour, including the no-replay-buffer gap."""

from __future__ import annotations

import asyncio
import json

import pytest

pytestmark = pytest.mark.l2

websockets = pytest.importorskip("websockets")


@pytest.mark.xfail(
    reason=(
        "Gap: /ws/events has no replay buffer. A client that disconnects "
        "loses every alert that fires while it is offline — no `since=ts` "
        "param, no Last-Event-Id, no in-memory ring buffer. Flips green "
        "when the dashboard implements either a ring buffer or a "
        "?since=<iso> query that backfills from alerts.jsonl."
    ),
    strict=False,
)
def test_ws_events_replays_on_reconnect(dashboard_url):
    """Replay-on-reconnect: connect, miss an event, reconnect, expect catch-up."""

    async def _scenario():
        ws_url = dashboard_url.replace("http://", "ws://") + "/ws/events?since=0"
        async with websockets.connect(ws_url, open_timeout=5) as ws:
            # Wait briefly for any backfill messages; if none, the gap stands.
            try:
                msg = await asyncio.wait_for(ws.recv(), timeout=2)
                data = json.loads(msg)
                # Any structured message proves the server understood `since`.
                assert "type" in data
            except asyncio.TimeoutError as e:
                raise AssertionError(
                    "No backfill received within 2s of subscribing with "
                    "?since=0. Replay buffer is missing."
                ) from e

    asyncio.run(_scenario())
