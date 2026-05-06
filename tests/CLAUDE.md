# RTT Test Harness

This directory is the oracle that gates every refactor of RTT. The upcoming
contracts + evaluator-core extraction must run through `make test-baseline`
and ship a baseline that is byte-equivalent to (or strictly better than) the
committed one. There is no other gate.

## Four test layers

| Layer | Directory | Catches | Gate |
|---|---|---|---|
| **L0 evaluator** | `tests/l0_evaluator/` | Rule logic, sequence semantics, exclude_patterns wiring, FP/miss drift on the labeled corpus + benchmark BENIGN_SCENARIOS. Pure-function tests over `rtt.evaluate.evaluate(...)` with a hermetic `RTT_RULES_DIR`. | Always run |
| **L1 ingress** | `tests/l1_ingress/` | Shape of `commands.jsonl` lines (JSONSchema), snapshot of canonicalized golden corpus, hook in fresh subshell, install.sh sanity, dead-code call-sites. | Always run |
| **L2 dashboard** | `tests/l2_dashboard/` | `/api/*` endpoints, `/ws/events` replay semantics, end-to-end command->alert latency over a live `rtt-sandbox` container + dashboard process. | `RUN_DOCKER=1` |
| **L3 e2e** | `tests/l3_e2e/` | Real-shell replay through the running container; **the keystone hook-unset negative test**; rule-mutation differential. | `RUN_E2E=1` |

Plus two cross-cutting collections:

| | Directory | What it does |
|---|---|---|
| **coverage_map** | `tests/coverage_map/` | One adversarial bypass per file. Every test is `xfail` until the architectural fix lands (BPF agent, content-hash rules, etc.). |
| **refactor_invariants** | `tests/refactor_invariants/` | Meta tests: no module-level `RTT_DIR`, evaluator does no I/O, JSONL schema conformance, end-to-end golden differential, systemic gaps (off-host shipper, tamper detection, argv-only logging, blocking detection). |

And a special-case layer:

| | Directory | What it does |
|---|---|---|
| **contracts** | `tests/contracts/` | Activates the moment `rtt.contracts` lands. `pytest.importorskip` makes these tests inert until the package exists, so the harness can ship BEFORE the refactor. |

## Layer gating (env vars)

```
pytest                       # L0 + L1
RUN_DOCKER=1 pytest          # + L2
RUN_E2E=1    pytest          # + L3 + coverage_map (which depends on L3 setup)
RUN_ALL=1    pytest          # everything
```

Convention adapted from `services/CLAUDE.md`. The principle: the layer with
the lowest infrastructure footprint runs by default; heavier layers opt in.
A failing PR check at the cheap layer is the cheapest signal.

## Verification cache

Per the repo's root CLAUDE.md, this section lists high-fidelity, non-gameable
checks worth their context. Each entry must catch a failure mode that a
weaker check would miss.

### 1. Hook-unset negative test (B1) — `tests/l3_e2e/test_hook_unset_negative.py`

**What.** Replay a curated malicious corpus through the live container twice.
Once with the hook active (default). Once with `_RTT_LOADED=1` preset so the
hook's guard short-circuits sourcing. Tag each command with a unique marker
so cross-run pollution is impossible. Assert that the disabled run produces
ZERO new alert lines tagged with the disabled-run marker.

**Failure mode it catches.** "We shelled into evaluate.py ourselves." Without
this check, every other L3 test would still pass if the trap-binding broke
silently (e.g., a refactor renames `_rtt_preexec` and the trap binds nothing)
because evaluate.py still flags malicious commands when invoked directly.
This test is the only one that pins the trap -> hook -> evaluate.py chain.

**Why non-gameable.** It compares pre/post snapshots of `~/.rtt/logs/alerts.jsonl`
on the live system with unique tags per run. There is no mock surface to fake.

### 2. Rule-mutation differential (F1) — `tests/l3_e2e/test_rule_mutation_differential.py`

**What.** Snapshot alert count for `cat /etc/shadow`. Inject an empty
`RTT_RULES_DIR` and an empty `RTT_SIGMA_DIR`. Re-run. Expect ZERO new alerts.
Restore. Re-run. Expect alerts to come back.

**Failure mode it catches.** Rule-loader caches that don't invalidate on env
change. Refactors that accidentally hard-code the rules dir. The whole class
of "rules silently stop loading" bugs that a unit test on `load_rules()`
would miss because the unit test would just be reading the same files.

**Why non-gameable.** Live alerts.jsonl is the oracle, not a function return.

### 3. Schema + snapshot dual check on golden ingress corpus — `tests/l1_ingress/`

**What.** Two complementary tests over `tests/fixtures/ingress_events/raw.jsonl`:

  - `test_ingress_schema.py` validates each line against `tests/fixtures/schemas/ingress_event.schema.json`.
  - `test_ingress_snapshot.py` canonicalizes each raw line (drops `ts`, `tty`, `user`, `cwd`)
    and compares to the committed `golden.jsonl` byte-for-byte.

**Failure mode it catches.** Either alone is gameable. A refactor that
changes field names is caught only by the schema. A refactor that preserves
schema but silently drops unicode characters from `cmd` (a real failure mode
for shell-escape edge cases) is caught only by the snapshot. You need BOTH.

**Why non-gameable.** Canonical-form comparison ignores volatile fields, so
genuine semantic drift can't be hidden in timestamp jitter.

## xfail catalogue — bug bounty board

Every `xfail` in this suite documents a real bug or gap. When the underlying
issue is fixed, the test flips green automatically. CI uses
`tests/baseline.json` to detect such flips and prompt the human to remove
the `xfail` marker (= bug-bounty redeemed).

### Drift / encoding bugs

- `test_alert_timestamp_canonical.py::test_all_alert_timestamps_canonical`
  — sigma rules emit `...+00:00Z`; web/app.py compounds it via `replace("Z", "+00:00")`
  to produce `+00:00+00:00`, raises `ValueError`, swallowed silently.

### Sequence rule bugs

- `test_sequence_rules.py::test_sequence_fires_only_once_per_session`
  — sequence rules re-fire on every subsequent command after the pattern completes.
- `test_sequence_rules.py::test_sequence_window_is_time_not_count`
  — `window` is a command count, not a time delta.

### Hook bugs

- `test_hook_in_subshell.py::test_diff_capture_works_in_non_interactive_shell`
  — `bash -c` skips PROMPT_COMMAND so diff capture orphans staging files in
  `~/.rtt/diffs/staging/`.
- `test_hook_in_subshell.py::test_caller_provided_session_id_respected`
  — `RTT_SESSION_ID=A` env override silently clobbered by `rtt_hook.sh:21`.

### Install / dead code

- `test_install_sh.py::test_install_sh_targets_exist`
  — `install.sh` chmods nonexistent `bin/`; fresh install fails closed.
- `test_dead_code_callsites.py::test_rtt_watchdog_either_invoked_or_removed`
  — `hooks/rtt_watchdog.sh` is never invoked from anywhere (only referenced
  by anti-tampering rules that defend against it being killed).
- `test_dead_code_callsites.py::test_evaluator_diff_dead_method_removed`
  — `web/app.py:_evaluate_diff` is dead per the comment at line 188.

### Rule library

- `test_exclude_patterns_wired.py::test_default_rules_use_exclude_patterns`
  — `exclude_patterns` field is documented in the schema but no shipped rule uses it.
- `test_benign_no_false_positives.py` (KNOWN_FALSE_POSITIVES dict)
  — sigma `.pub` exclusion missing on SSH key reads; sigma `base64` rule
  overmatches encode-only invocations.

### Detection coverage

- `test_known_malicious.py` (KNOWN_DETECTION_GAPS dict): 11 documented
  bypass classes (DNS exfil via socket, ICMP hex payloads, HTTP query exfil,
  encoded cred reads, /proc/*/environ scrape, history -d, exfil support
  stages, ssh-dir list, dd cred read, tar cred bundle, curl stdin upload).

### Adversarial bypasses (coverage_map/)

- subshell `( cat /etc/shadow )` — DEBUG trap doesn't see child shells.
- pipeline-stage-2 `cat /etc/passwd | head -1` — only stage 1 observed.
- base64-pipe-to-bash — caught today only by sigma's overmatching `base64 -d` rule.
- symlink games — argv keyed on reader binary, not target path.
- post-tamper window — after `trap - DEBUG`, subsequent commands escape entirely.

### Dashboard gaps

- `test_dashboard_http.py::test_get_alerts_endpoint`
  — no `GET /api/alerts` (clients can only stream).
- `test_dashboard_http.py::test_label_endpoint_is_alert_keyed`
  — `/api/dataset/label` is content-keyed, can't pin a specific alert.
- `test_dashboard_ws_replay.py::test_ws_events_replays_on_reconnect`
  — `/ws/events` has no replay buffer; disconnect = data loss.

### Refactor blockers

- `test_no_module_level_rtt_dir.py::test_no_path_globals_outside_contracts`
  — 8 sites hard-code `os.path.expanduser("~/.rtt")`. Flips green when
  `rtt.contracts.config.RttPaths` extracts.
- `test_evaluator_no_io.py::test_evaluate_does_no_io`
  — `evaluate(cmd)` reads YAML + `commands.jsonl`. Flips green when
  `evaluator_core.evaluate(cmd, rules, recent)` becomes a pure function.

### Systemic gaps

- `test_systemic_gaps.py::test_off_host_shipper_present`
  — alerts/commands stay local. A single-host attacker erases evidence.
- `test_systemic_gaps.py::test_alerts_log_tamper_detection_exists`
  — `echo "" > alerts.jsonl` succeeds silently.
- `test_systemic_gaps.py::test_ingress_event_carries_pid_path_exit_code`
  — argv-only logging; no resolved binary path, no PID, no exit code.
- `test_systemic_gaps.py::test_evaluator_supports_blocking_mode`
  — detection is post-hoc. `evaluate.py:219-226` writes file, exits 1, but
  the malicious command already ran.

## L2/L3 container choice

We **reuse** the already-running `rtt-sandbox` container instead of booting
ephemeral via testcontainers. Reasons:

  1. The dev-loop matches the test environment one-to-one. A test failure
     here is reproducible by the dev with no extra setup.
  2. `docker compose up` for an ephemeral container costs ~30s per session.
  3. No new failure surface (network, image build).

The trade-off: tests must be additive and self-tagging. Every command sent
to the container carries a `# rtt-l2-<ms>` or `# rtt-l3-<ms>` marker so
assertions filter on the marker, never on raw line counts. Cross-test
pollution is therefore impossible.

If a future test needs a clean container (e.g., to test the install path),
boot one inside that test using `subprocess.run(["docker", "run", "--rm", ...])`
rather than promoting it to a session fixture.

## Hermeticity contract

| Layer | What it may touch |
|---|---|
| L0 | `tmp_path` only. Patches `RTT_RULES_DIR`, `RTT_SIGMA_DIR`, `RTT_LOGS_DIR` via `monkeypatch.setenv`. Reloads `rtt.evaluate` so module-level constants pick up the env. |
| L1 | `tmp_path` + repo source files (read-only). Subshell sourcing of `hooks/rtt_hook.sh` writes only to `tmp_path`-rooted `HOME`. |
| L2 | Live container + dashboard. Writes to dashboard endpoints are tagged with a unique per-test ID; never deleted. |
| L3 | Live container. Writes are tagged. **Never** writes to `~/.rtt` on the host. |

Any test that writes outside `tmp_path` (or outside the container) without a
unique tag is a bug — file an issue and revert.

## Required pre-work patches in this PR

1. `rtt/evaluate.py:25-30` — accept `RTT_RULES_DIR`, `RTT_SIGMA_DIR`,
   `RTT_LOGS_DIR` env overrides. Without this, every L0/L3 test is
   non-hermetic. Patch is one line per constant.

No other source-tree changes ship with this PR. Every other bug above is
captured as `xfail` and remains for a future PR.

## Adding a new test

  1. Pick the layer (start at L0; only escalate if the layer above can't
     make the assertion).
  2. If you're capturing a known bug, mark `@pytest.mark.xfail(reason=...)`
     with a docstring that names (a) the bypass mechanism / failure mode,
     (b) the future fix that flips it green.
  3. If you're adding a verification-cache-worthy check, write the entry in
     this file FIRST. The check is more valuable than the prose only if
     the prose explains why a weaker check wouldn't suffice.
  4. Use the assertion idiom: filter by `rule_id == X AND command CONTAINS tag`,
     never by line count.

## Refactor differential workflow

The contracts+evaluator-core refactor PR's success oracle is `make test-baseline`.

  1. Before the refactor: run `make test-baseline` from main. Commit the
     resulting `tests/baseline.json` if not already committed.
  2. Seed `tests/fixtures/golden_output/evaluator_alerts.jsonl` once via:
     ```bash
     python3 -c "from tests.refactor_invariants.test_refactor_differential \
       import regenerate_golden; regenerate_golden()"
     ```
  3. After the refactor: re-run `make test-baseline`. The diff vs the
     committed baseline must be:
     - same set of `passed` test ids,
     - same or smaller `xfailed` set (xfails that newly pass = bug fixed,
       great — remove the marker),
     - zero new `failed` or `error`.
  4. The golden differential test (`test_refactor_differential.py::test_golden_matches`)
     additionally pins per-corpus alert content. Fields under `MAY_CHANGE`
     (today: `ts`) are allowed to differ; everything else must match.
