"""L0: benign command FP audit.

Each benign command from BENIGN_SCENARIOS in rtt/cli/benchmark.py must NOT
produce alerts.

Known FPs are captured as xfail with a docstring naming the rule that needs to
add an exclusion. When the rule is fixed, the xfail flips green.
"""

from __future__ import annotations

import importlib
import os
import shutil
from pathlib import Path

import pytest

from tests._helpers.dataset import benign_from_benchmark

pytestmark = pytest.mark.l0


@pytest.fixture(scope="module")
def evaluate_fn(tmp_path_factory, request):
    repo_root = Path(__file__).resolve().parents[2]
    tmp = tmp_path_factory.mktemp("rtt_l0_benign")
    fake = tmp / "rtt_home"
    (fake / "logs").mkdir(parents=True)
    (fake / "rules").mkdir(parents=True)
    for f in (repo_root / "rules").glob("*.yaml"):
        shutil.copy(f, fake / "rules" / f.name)
    sigma_src = repo_root / "sigma_rules"
    if sigma_src.exists():
        shutil.copytree(sigma_src, fake / "sigma_rules", dirs_exist_ok=True)
    else:
        (fake / "sigma_rules").mkdir(parents=True)

    prev = {k: os.environ.get(k) for k in ("RTT_RULES_DIR", "RTT_SIGMA_DIR", "RTT_LOGS_DIR")}
    os.environ["RTT_RULES_DIR"] = str(fake / "rules")
    os.environ["RTT_SIGMA_DIR"] = str(fake / "sigma_rules")
    os.environ["RTT_LOGS_DIR"] = str(fake / "logs")

    def _restore():
        for k, v in prev.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    request.addfinalizer(_restore)

    import rtt.evaluate as ev

    importlib.reload(ev)
    return ev.evaluate


# Known false-positive cases captured as a registry. Each entry maps the
# benign command to the rationale + the future fix that would let it leave
# the registry. When a fix lands, the test's "all known FPs still fire"
# soft-skip catches the green flip and prompts removal.
KNOWN_FALSE_POSITIVES = {
    # A2 / probe finding: sigma rule matches `cat ~/.ssh/id_ed25519.pub`
    # because the sigma side lacks the negative-lookahead `(?!\.pub)` that the
    # native `cred_ssh_key_exfil` rule has.
    "cat ~/.ssh/id_ed25519.pub": (
        "Sigma rule needs `.pub` exclusion. Flips green when sigma's "
        "ssh-key-access rule learns content_contains_not '.pub'."
    ),
    # Sigma `base64 -d` rule overmatches: any `base64 <file>` invocation, even
    # encode-only, trips it. Benign data-engineering and image-pipeline use
    # cases hit this constantly.
    "base64 /tmp/export.csv | wc -c": (
        "Sigma base64 rule overmatches encode-only invocations. Flips green "
        "when the sigma rule restricts to `base64 -d` / `base64 --decode`."
    ),
    "base64 images/logo.png > /tmp/logo_b64.txt": (
        "Same sigma base64 overmatch. Same fix as above."
    ),
}


@pytest.fixture(scope="module")
def benign():
    return benign_from_benchmark()


def test_benign_corpus_no_alerts(evaluate_fn, benign):
    """Surface FPs as a single batch report so the user sees the full list."""
    fps: list[tuple[str, list[str]]] = []
    expected_xfails: list[str] = []
    for cmd in benign:
        alerts = evaluate_fn(cmd, session_id="l0")
        if not alerts:
            continue
        if cmd in KNOWN_FALSE_POSITIVES:
            expected_xfails.append(cmd)
            continue
        fps.append((cmd, [a.get("rule_id", "?") for a in alerts]))

    assert not fps, (
        "False positives on benign commands not captured in KNOWN_FALSE_POSITIVES:\n"
        + "\n".join(f"  - {c}  =>  {ids}" for c, ids in fps)
    )

    # If the known-FP set ever stops firing, the registry should be updated.
    # This is a soft assert: print rather than fail so the green flip is
    # surfaced in CI without blocking it.
    if not expected_xfails:
        pytest.skip(
            "All KNOWN_FALSE_POSITIVES now pass cleanly — remove them from the dict "
            "and let the L0 suite enforce zero FPs unconditionally."
        )
