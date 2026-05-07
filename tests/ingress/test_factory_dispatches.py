"""Tests for build_ingress factory dispatch via RttPaths.ingress_kind."""
from __future__ import annotations

from pathlib import Path

import pytest

from rtt.contracts import RttPaths
from rtt.ingress import BashHookIngress, BpfRingbufIngress, build_ingress


pytestmark = pytest.mark.xfail(
    reason=(
        "TODO(ingress-factory): validates that build_ingress() dispatches to the "
        "correct IngressClient implementation based on RttPaths.ingress_kind. "
        "Flips green once rtt-ingress package is installed."
    ),
    strict=False,
)


def make_paths(tmp_path: Path, ingress_kind: str = "bash") -> RttPaths:
    return RttPaths(
        rtt_dir=tmp_path,
        rules_dir=tmp_path / "rules",
        sigma_dir=tmp_path / "sigma",
        logs_dir=tmp_path / "logs",
        commands_log=tmp_path / "logs" / "commands.jsonl",
        alerts_log=tmp_path / "logs" / "alerts.jsonl",
        ingress_kind=ingress_kind,  # type: ignore[arg-type]
    )


def test_bash_ingress_kind_returns_bash_hook(tmp_path):
    """build_ingress returns BashHookIngress when ingress_kind='bash'."""
    paths = make_paths(tmp_path, "bash")
    result = build_ingress(paths)
    assert isinstance(result, BashHookIngress)


def test_bpf_ingress_kind_returns_bpf_stub(tmp_path):
    """build_ingress returns BpfRingbufIngress when ingress_kind='bpf'."""
    paths = make_paths(tmp_path, "bpf")
    result = build_ingress(paths)
    assert isinstance(result, BpfRingbufIngress)


def test_default_ingress_kind_is_bash(tmp_path):
    """Default ingress_kind ('bash') produces BashHookIngress."""
    paths = make_paths(tmp_path)  # default is "bash"
    result = build_ingress(paths)
    assert isinstance(result, BashHookIngress)
