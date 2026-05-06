# RTT test harness — see tests/CLAUDE.md for the layered convention.
#
# Default `make test` runs L0+L1 only (no docker, no live system). This is
# the layer every PR must pass and what CI gates on.
#
# `make test-docker` adds L2 (dashboard endpoints + websockets). Requires
# the rtt-sandbox container running and port 8000 reachable (or auto-boot).
#
# `make test-e2e` adds L3 (real-shell replay, hook-unset negative test,
# rule-mutation differential, coverage_map adversarial corpus).
#
# `make test-baseline` runs everything available and writes a JSON record
# of pass/xfail/skip counts to tests/baseline.json. CI compares against
# this to detect green-flips of expected-fail tests (= a bug got fixed)
# without manual review.

PYTEST ?= python3 -m pytest

.PHONY: test test-docker test-e2e test-baseline test-help

test-help:
	@echo "make test           - L0 + L1 (no docker, no e2e)"
	@echo "make test-docker    - L0 + L1 + L2 (requires rtt-sandbox)"
	@echo "make test-e2e       - L0 + L1 + L2 + L3 + coverage_map"
	@echo "make test-baseline  - all layers, write tests/baseline.json"

test:
	$(PYTEST) -q

test-docker:
	RUN_DOCKER=1 $(PYTEST) -q

test-e2e:
	RUN_DOCKER=1 RUN_E2E=1 $(PYTEST) -q

test-baseline:
	RUN_DOCKER=1 RUN_E2E=1 $(PYTEST) tests/ \
		-q --tb=no -rN \
		-p tests._helpers.baseline_plugin \
		--baseline-output=tests/baseline.json
