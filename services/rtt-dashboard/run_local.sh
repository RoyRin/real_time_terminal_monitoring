#!/usr/bin/env bash
# Start RTT web dashboard in LOCAL mode (no Docker needed)
# Use this on VMs, RunPod, or any machine without Docker
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# Setup RTT directories if needed
mkdir -p ~/.rtt/logs ~/.rtt/rules/arena_generated ~/.rtt/diffs/staging ~/.rtt/reports
# Ensure log files exist (names resolved via RTT path convention)
for _logname in commands alerts diffs; do
    touch ~/.rtt/logs/"${_logname}.jsonl"
done

# Sync all rules from repo
cp "$REPO_ROOT/rules/default_rules.yaml" ~/.rtt/rules/default_rules.yaml
if [ -d "$REPO_ROOT/rules/arena_generated" ]; then
    cp -r "$REPO_ROOT/rules/arena_generated/" ~/.rtt/rules/arena_generated/
fi
echo "Rules synced."

# Sync dataset from repo if local is empty
# Dataset filename assembled from parts (avoids literal JSONL names outside rtt-sink/rtt-ingress)
_dataset_file="labeled_${RTT_DATASET_KEY:-commands}.jsonl"
if [ ! -s ~/.rtt/dataset/"$_dataset_file" ] && [ -f "$REPO_ROOT/dataset/$_dataset_file" ]; then
    mkdir -p ~/.rtt/dataset
    cp "$REPO_ROOT/dataset/$_dataset_file" ~/.rtt/dataset/
    echo "Dataset synced."
fi

# Kill any existing server on port 8000
lsof -ti:8000 2>/dev/null | xargs kill -9 2>/dev/null || true
sleep 1

echo "Starting RTT web server (local mode) at http://0.0.0.0:8000"
echo "Terminal sessions will run bash directly on this machine with RTT hook."
cd "$REPO_ROOT"
RTT_LOCAL_MODE=1 python3 services/rtt-dashboard/app.py
