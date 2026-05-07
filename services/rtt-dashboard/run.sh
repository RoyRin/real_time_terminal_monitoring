#!/usr/bin/env bash
# Start the RTT web dashboard
set -euo pipefail

# Resolve to repo root (services/rtt-dashboard/ is a subdirectory)
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# Ensure container is running
if ! docker inspect -f '{{.State.Running}}' rtt-sandbox 2>/dev/null | grep -q true; then
    echo "Starting container..."
    cd "$SCRIPT_DIR"
    docker compose up -d
fi

# Sync rules into container
if [ -d "$HOME/.rtt/rules/arena_generated" ]; then
    docker cp "$HOME/.rtt/rules/arena_generated" rtt-sandbox:/root/.rtt/rules/arena_generated 2>/dev/null || true
fi
docker cp "$REPO_ROOT/rules/default_rules.yaml" rtt-sandbox:/root/.rtt/rules/default_rules.yaml 2>/dev/null || true

# Kill any existing server on port 8000
lsof -ti:8000 | xargs kill -9 2>/dev/null || true
sleep 1

echo "Starting web server at http://localhost:8000"
cd "$REPO_ROOT"
python3 services/rtt-dashboard/app.py
