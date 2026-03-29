#!/usr/bin/env bash
# Start the RTT web dashboard
set -euo pipefail
cd "$(dirname "$0")"

# Ensure container is running
if ! docker inspect -f '{{.State.Running}}' rtt-sandbox 2>/dev/null | grep -q true; then
    echo "Starting container..."
    docker compose up -d
fi

# Kill any existing server on port 8000
lsof -ti:8000 | xargs kill -9 2>/dev/null || true
sleep 1

echo "Starting web server at http://localhost:8000"
cd ..
python3 web/app.py
