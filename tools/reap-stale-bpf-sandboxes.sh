#!/usr/bin/env bash
# reap-stale-bpf-sandboxes.sh — Out-of-band reaper for orphaned BPF test sandboxes.
#
# Run this script nightly (e.g., via cron) to clean up any rtt-bpf-test-*
# sandboxes that were orphaned by a crashed or interrupted test session.
#
# Strategy
# --------
# 1. List all provisioned sandboxes via duoidal.
# 2. Filter to names matching "rtt-bpf-test-*".
# 3. Filter to sandboxes created more than 1 hour ago.
# 4. Deprovision each matching sandbox.
#
# Prerequisites
# -------------
#   - pnpm available on PATH
#   - duoidal plugin available (pnpm exec duoidal)
#   - jq available on PATH for JSON parsing
#
# Usage
#   ./tools/reap-stale-bpf-sandboxes.sh
#   # or via cron (hourly):
#   0 * * * * /path/to/repo/tools/reap-stale-bpf-sandboxes.sh >> /var/log/rtt-sandbox-reaper.log 2>&1
#
# Related
#   tests/system/conftest.py — Layer 2 (atexit/signal) and Layer 1 (pytest yield) cleanup.
#   This script is Layer 3: out-of-band, time-based cleanup.

set -euo pipefail

SANDBOX_PREFIX="rtt-bpf-test-"
MAX_AGE_SECONDS=3600  # 1 hour

log() {
    echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] $*"
}

# Verify required tools are available.
for tool in pnpm jq; do
    if ! command -v "$tool" &>/dev/null; then
        log "ERROR: required tool '$tool' not found on PATH — aborting"
        exit 1
    fi
done

log "Listing all sandboxes..."
sandbox_json="$(pnpm exec duoidal sandbox list --json 2>/dev/null)" || {
    log "ERROR: 'pnpm exec duoidal sandbox list --json' failed — aborting"
    exit 1
}

# Parse the JSON array; filter by name prefix and age.
# Expected JSON schema: array of objects with at least:
#   { "name": "...", "created_at": "<ISO-8601 timestamp>" }
now_epoch="$(date +%s)"

reaped=0
failed=0

while IFS= read -r sandbox_name; do
    [[ -z "$sandbox_name" ]] && continue

    log "Deprovisioning stale sandbox: $sandbox_name"
    if pnpm exec duoidal sandbox deprovision --name "$sandbox_name"; then
        log "  OK: $sandbox_name deprovisioned"
        (( reaped++ )) || true
    else
        log "  WARN: deprovision failed for $sandbox_name (may already be gone)"
        (( failed++ )) || true
    fi
done < <(
    # Filter: name starts with prefix AND created_at is older than MAX_AGE_SECONDS
    echo "$sandbox_json" | jq -r --arg prefix "$SANDBOX_PREFIX" --argjson max_age "$MAX_AGE_SECONDS" --argjson now "$now_epoch" '
        .[] |
        select(.name | startswith($prefix)) |
        select(
            ($now - (.created_at | fromdateiso8601)) > $max_age
        ) |
        .name
    ' 2>/dev/null || true
)

log "Done. Reaped: $reaped sandbox(es). Failed: $failed."
