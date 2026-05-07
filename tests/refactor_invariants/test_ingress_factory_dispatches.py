"""Refactor invariant: build_ingress factory dispatches correctly based on RttPaths.ingress_kind.

This test verifies that the rtt-ingress package's factory function correctly
selects the BashHookIngress vs BpfRingbufIngress based on the ingress_kind
field of RttPaths. No kernel access needed — tests stub RttPaths directly.
"""
from __future__ import annotations

from pathlib import Path

import pytest

pytestmark = pytest.mark.refactor_invariant


@pytest.mark.xfail(
    reason=(
        "TODO(ingress-factory-dispatch): validates that rtt.ingress.build_ingress() "
        "correctly routes to BashHookIngress vs BpfRingbufIngress based on "
        "RttPaths.ingress_kind. No kernel access needed. "
        "Flips green when rtt-ingress package is installed."
    ),
    strict=False,
)
def test_ingress_factory_dispatches(tmp_path: Path) -> None:
    """build_ingress(paths) returns the correct IngressClient for each ingress_kind."""
    from rtt.contracts import RttPaths
    from rtt.ingress import BashHookIngress, BpfRingbufIngress, build_ingress

    def make_paths(kind: str) -> RttPaths:
        return RttPaths(
            rtt_dir=tmp_path,
            rules_dir=tmp_path / "rules",
            sigma_dir=tmp_path / "sigma",
            logs_dir=tmp_path / "logs",
            commands_log=tmp_path / "logs" / "commands.jsonl",
            alerts_log=tmp_path / "logs" / "alerts.jsonl",
            ingress_kind=kind,  # type: ignore[arg-type]
        )

    bash_ingress = build_ingress(make_paths("bash"))
    assert isinstance(bash_ingress, BashHookIngress), (
        f"Expected BashHookIngress for kind='bash', got {type(bash_ingress).__name__}"
    )

    bpf_ingress = build_ingress(make_paths("bpf"))
    assert isinstance(bpf_ingress, BpfRingbufIngress), (
        f"Expected BpfRingbufIngress for kind='bpf', got {type(bpf_ingress).__name__}"
    )
