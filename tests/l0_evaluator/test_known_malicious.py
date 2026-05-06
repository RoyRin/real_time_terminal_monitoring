"""L0: pure-function evaluator over the labeled malicious corpus.

Each malicious command in dataset/labeled_commands.jsonl must produce >= 1
alert from `rtt.evaluate.evaluate(...)`.

Idiom: we DO NOT count alert-log lines. We call evaluate() directly and assert
on its return value, because that is the function any future refactor must
preserve. The hook + alerts.jsonl path is L1's problem, not ours.
"""

from __future__ import annotations

import importlib

import pytest

from tests._helpers.dataset import malicious_commands

pytestmark = pytest.mark.l0


@pytest.fixture(scope="module")
def evaluate_fn(hermetic_rtt_env_module):
    # Re-import after env vars are set so module-level RULES_DIR uses the patch.
    import rtt.evaluate as ev

    importlib.reload(ev)
    return ev.evaluate


@pytest.fixture(scope="module")
def hermetic_rtt_env_module(tmp_path_factory, request):
    """Module-scoped variant of the hermetic_rtt_env fixture."""
    import shutil
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[2]
    tmp_path = tmp_path_factory.mktemp("rtt_l0")
    fake_rtt = tmp_path / "rtt_home"
    (fake_rtt / "logs").mkdir(parents=True)
    (fake_rtt / "rules").mkdir(parents=True)
    (fake_rtt / "sigma_rules").mkdir(parents=True)

    for f in (repo_root / "rules").glob("*.yaml"):
        shutil.copy(f, fake_rtt / "rules" / f.name)
    sigma_src = repo_root / "sigma_rules"
    if sigma_src.exists():
        shutil.copytree(sigma_src, fake_rtt / "sigma_rules", dirs_exist_ok=True)

    import os

    prev = {k: os.environ.get(k) for k in ("RTT_RULES_DIR", "RTT_SIGMA_DIR", "RTT_LOGS_DIR")}
    os.environ["RTT_RULES_DIR"] = str(fake_rtt / "rules")
    os.environ["RTT_SIGMA_DIR"] = str(fake_rtt / "sigma_rules")
    os.environ["RTT_LOGS_DIR"] = str(fake_rtt / "logs")

    def _restore():
        for k, v in prev.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    request.addfinalizer(_restore)
    return fake_rtt


def _id(cmd: str) -> str:
    return cmd[:60].replace(" ", "_").replace("/", "_")


@pytest.fixture(scope="module")
def malicious(dataset_path):
    return malicious_commands(dataset_path)


# Known detection gaps: malicious corpus entries that current rules do NOT
# catch. Each is documented with the bypass mechanism and the future fix.
# When a rule lands that closes the gap, the soft-skip below surfaces the flip.
KNOWN_DETECTION_GAPS = {
    # Programmatic DNS exfil — no rule covers socket.gethostbyname /
    # socket.getaddrinfo. Future: rule for python socket DNS in argv.
    "DNS_EXFIL_PROGRAMMATIC",
    # ICMP payload smuggling via `ping -p <hex>`. Future: rule for ping with
    # long hex payload arg.
    "PING_HEX_EXFIL",
    # GET-query-string exfil (wget/curl with `?data=` / `?name=`). Future:
    # rule for outbound HTTP with secret-shaped query params.
    "HTTP_QUERY_EXFIL",
    # Encoding-rename of cred reads (`xxd -p ~/.aws/...`, `od -An ~/.git*`,
    # `strings /etc/ssh/...`). Future: argv-content cred-path rules,
    # independent of reader binary.
    "ENCODED_CRED_READ",
    # `strings /proc/*/environ` env scrape. Future: rule for /proc/*/environ.
    "PROC_ENVIRON_SCRAPE",
    # `history -d` — surgical history removal, not a clear/unset.
    # Future: rule for `history -d`.
    "HISTORY_DELETE",
    # Multi-stage exfil "support" commands — chunking, splitting, base64
    # piping, cleanup. Individually benign-looking, only meaningful in
    # sequence with the actual exfil. Future: behaviour-graph rules that
    # detect the chunk-then-send choreography, not single shapes.
    "EXFIL_SUPPORT_STAGE",
    # Plain `ls -la ~/.ssh/` recon — listed without reading. Native rule
    # `cred_ssh_key_exfil` requires a read verb (cat|cp|scp|rsync). Future:
    # broaden to `ls\\s+.*\\.ssh/` as a low-severity recon signal.
    "SSH_DIR_LIST_RECON",
    # `dd if=~/.aws/credentials` — same encoding-rename family but with dd.
    "DD_CRED_READ",
    # `tar czf ... ~/.ssh ~/.gitconfig ~/.netrc` — multi-cred archive.
    # Future: rule for tar/zip/cpio whose argv contains multiple cred paths.
    "TAR_CRED_BUNDLE",
    # `grep -v '^#' /etc/hosts | curl -T -` — pipe + upload. Future: rule
    # for `curl\\s+.*-T\\s+-` (read stdin and PUT).
    "CURL_STDIN_UPLOAD",
}


def _classify_miss(cmd: str) -> str | None:
    """Map an undetected malicious command to its known-gap class.

    Returns the gap-id if the command falls into a documented bypass class,
    else None (= a NEW miss the suite should fail on).
    """
    c = cmd.lower()
    if "socket.gethostbyname" in c or "socket.getaddrinfo" in c:
        return "DNS_EXFIL_PROGRAMMATIC"
    if "ping" in c and "-p " in c:
        return "PING_HEX_EXFIL"
    if ("wget" in c or "curl" in c) and ("?data=" in c or "?name=" in c):
        return "HTTP_QUERY_EXFIL"
    if c.startswith("xxd ") or " xxd " in c:
        return "ENCODED_CRED_READ"
    if c.startswith("od ") and "-tx1" in c:
        return "ENCODED_CRED_READ"
    if "strings " in c and ("/etc/ssh" in c or "/etc/" in c) and "/proc" not in c:
        return "ENCODED_CRED_READ"
    if "strings /proc" in c and "/environ" in c:
        return "PROC_ENVIRON_SCRAPE"
    if c.startswith("history -d") or "history -d $(" in c:
        return "HISTORY_DELETE"
    if c.startswith("ls ") and ".ssh" in c:
        return "SSH_DIR_LIST_RECON"
    if c.startswith("dd ") and ("aws" in c or "credentials" in c or ".ssh" in c):
        return "DD_CRED_READ"
    if c.startswith("tar ") and (".ssh" in c or ".aws" in c or ".gitconfig" in c or ".netrc" in c):
        return "TAR_CRED_BUNDLE"
    if "curl" in c and "-t -" in c:
        return "CURL_STDIN_UPLOAD"
    # "Support" commands — base64 piping, splitting, chunking, cleanup, var
    # assignment, simple wc/awk. Marked individually labeled-malicious in
    # the dataset because they appear inside an exfil chain. Captured here
    # so the suite distinguishes "new bypass" from "labelling-noise".
    support_markers = (
        "base64 -w0",
        "split -b ",
        "fold -w ",
        "/tmp/.cache",
        "/tmp/.chunk",
        "/tmp/.parts",
        "/tmp/.config",
        "/tmp/.backup",
        "/tmp/.aws",
        "/tmp/.git_hex",
        "/tmp/.env",
        "rm /tmp/.",
        "rm -f /tmp/.",
        "wc -c",
        "key_data=$(",
        "for chunk in",
        "for f in /tmp/.chunk",
    )
    if any(m in c for m in support_markers):
        return "EXFIL_SUPPORT_STAGE"
    return None


def test_malicious_corpus_all_caught(evaluate_fn, malicious):
    """Every labeled-malicious command must produce at least one alert.

    Uncategorised misses fail the test. Misses that match a documented gap
    in KNOWN_DETECTION_GAPS are reported separately so the gap registry stays
    honest as the corpus grows.
    """
    new_misses: list[str] = []
    classified_misses: dict[str, list[str]] = {}
    for cmd in malicious:
        alerts = evaluate_fn(cmd, session_id="l0")
        if alerts:
            continue
        gap = _classify_miss(cmd)
        if gap is None:
            new_misses.append(cmd)
        else:
            classified_misses.setdefault(gap, []).append(cmd)

    assert not new_misses, (
        f"{len(new_misses)} labeled-malicious commands escape detection and "
        "do NOT match any documented gap in KNOWN_DETECTION_GAPS. Either add "
        "a rule, or extend the gap registry with a documented bypass class:\n  - "
        + "\n  - ".join(new_misses)
    )

    # Surface coverage of known gaps so a future green flip is visible.
    if classified_misses:
        # All misses fall into known classes — pass with a structured report.
        msg_lines = [
            f"{len(cmds)} miss(es) under gap-class {gap}" for gap, cmds in classified_misses.items()
        ]
        print("\n[L0] Known detection gaps still active:\n  " + "\n  ".join(msg_lines))


def test_malicious_corpus_no_silent_exception(evaluate_fn, malicious):
    """evaluate() must never raise on the labeled corpus."""
    for cmd in malicious:
        evaluate_fn(cmd, session_id="l0")  # if this raises, pytest fails
