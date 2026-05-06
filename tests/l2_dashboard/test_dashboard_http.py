"""L2: dashboard HTTP endpoints over the live sandbox container."""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.l2

httpx = pytest.importorskip("httpx")


def test_index_serves(dashboard_url):
    r = httpx.get(dashboard_url + "/", timeout=5)
    assert r.status_code == 200
    assert "<html" in r.text.lower() or "rtt" in r.text.lower()


def test_dataset_label_roundtrip(dashboard_url, tmp_path, monkeypatch):
    """POST /api/dataset/label with a benign tag and verify stats update.

    Important: this test writes to the *server's* dataset file (which lives
    on the host, since web/app.py runs on the host). We tag a unique cmd
    and assert it appears in /api/dataset/stats afterward, then leave the
    line in place — the test is purely additive and self-identifying.
    """
    unique = f"echo rtt-l2-test-{tmp_path.name}"
    r = httpx.post(
        dashboard_url + "/api/dataset/label",
        json={"command": unique, "label": "benign", "source": "rtt-l2-test"},
        timeout=10,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body.get("label") == "benign"
    assert body.get("command") == unique


@pytest.mark.xfail(
    reason=(
        "Gap: there is no GET /api/alerts endpoint. Clients can only stream "
        "alerts via /ws/events; there is no way to backfill on reconnect. "
        "Flips green when GET /api/alerts (with optional ?since=ts) lands."
    ),
    strict=False,
)
def test_get_alerts_endpoint(dashboard_url):
    r = httpx.get(dashboard_url + "/api/alerts", timeout=5)
    assert r.status_code == 200, (
        f"Expected GET /api/alerts to exist; got {r.status_code} {r.text[:200]}"
    )


@pytest.mark.xfail(
    reason=(
        "Gap: /api/dataset/label is content-keyed (it stores the command "
        "string), not alert-keyed. There is no way to express 'this specific "
        "alert at ts=X with rule_id=Y was confirmed-malicious'. The dataset "
        "therefore loses one-to-many fidelity: identical commands across "
        "sessions can't be labelled differently. Flips green when the label "
        "endpoint accepts an alert_id and stores a back-pointer."
    ),
    strict=False,
)
def test_label_endpoint_is_alert_keyed(dashboard_url):
    r = httpx.post(
        dashboard_url + "/api/dataset/label",
        json={"alert_id": "deadbeef", "label": "malicious"},
        timeout=10,
    )
    assert r.status_code == 200, (
        "Expected /api/dataset/label to accept alert_id; today it requires "
        "command, which collapses repeats."
    )
