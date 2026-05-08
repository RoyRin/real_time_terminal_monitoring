#!/usr/bin/env bash
# reap-stale-bpf-sandboxes.sh — Out-of-band reaper for orphaned BPF test sandboxes.
#
# Run this script nightly (e.g., via cron) to clean up any rtt-bpf-test-*
# sandboxes that were orphaned by a crashed or interrupted test session.
#
# Strategy
# --------
# 1. Read /tmp/rtt-bpf-active-sandboxes.txt (sentinel file written by conftest.py).
# 2. For each name in the sentinel file, attempt duoidal sandbox deprovision.
# 3. If the sentinel is absent, check duoidal search for rtt-bpf-test-* resources
#    and deprovision any found (belt-and-suspenders for crashed agents).
#
# Prerequisites
# -------------
#   - duoidal available on PATH at /usr/local/bin/duoidal (NOT via pnpm exec)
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
SENTINEL_FILE="/tmp/rtt-bpf-active-sandboxes.txt"
DUOIDAL="${DUOIDAL_BIN:-duoidal}"  # override via env if needed

log() {
    echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] $*"
}

# Verify duoidal is available.
if ! command -v "$DUOIDAL" &>/dev/null; then
    log "ERROR: duoidal not found at '$DUOIDAL' — aborting"
    exit 1
fi

reaped=0
failed=0

deprovision_sandbox() {
    local name="$1"
    log "Deprovisioning sandbox: $name"
    if "$DUOIDAL" sandbox deprovision --name "$name" 2>&1; then
        log "  OK: $name deprovisioned"
        (( reaped++ )) || true
    else
        log "  WARN: deprovision failed for $name (may already be gone)"
        (( failed++ )) || true
    fi
}

# Layer 3a: Read from sentinel file (fastest path — written by conftest.py).
if [[ -f "$SENTINEL_FILE" ]]; then
    log "Reading sentinel: $SENTINEL_FILE"
    while IFS= read -r sandbox_name; do
        [[ -z "$sandbox_name" ]] && continue
        deprovision_sandbox "$sandbox_name"
    done < "$SENTINEL_FILE"
    rm -f "$SENTINEL_FILE"
    log "Sentinel processed and removed."
else
    log "No sentinel file found at $SENTINEL_FILE."
fi

# Layer 3b: Belt-and-suspenders — search for any rtt-bpf-test-* sandboxes via
# duoidal sandbox status probing. Tries the naming pattern used by conftest.py.
# This handles cases where the sentinel itself was lost (agent crash before write).
log "Probing for orphaned rtt-bpf-test-* sandboxes via duoidal..."
# duoidal has no 'sandbox list' command; use 'duoidal search' to find resources
# by name prefix. If this returns nothing, there are no orphans.
orphan_names=$("$DUOIDAL" search "$SANDBOX_PREFIX" 2>/dev/null \
    | grep -oE 'rtt-bpf-test-[0-9-]+' \
    | sort -u \
    || true)

if [[ -n "$orphan_names" ]]; then
    while IFS= read -r sandbox_name; do
        [[ -z "$sandbox_name" ]] && continue
        log "Found orphan via search: $sandbox_name"
        deprovision_sandbox "$sandbox_name"
    done <<< "$orphan_names"
else
    log "No orphaned sandboxes found via search."
fi

log "Done. Reaped: $reaped sandbox(es). Failed: $failed."
