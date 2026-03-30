#!/usr/bin/env bash
# Rebuild the RTT sandbox container and sync rules
set -euo pipefail
cd "$(dirname "$0")"
docker compose up -d --build

# Sync host rules into the container (arena-generated, custom, etc.)
if [ -d "$HOME/.rtt/rules/arena_generated" ]; then
    docker cp "$HOME/.rtt/rules/arena_generated" rtt-sandbox:/root/.rtt/rules/arena_generated
    echo "Synced arena-generated rules into container."
fi

# Copy latest default rules from repo
docker cp ../rules/default_rules.yaml rtt-sandbox:/root/.rtt/rules/default_rules.yaml

echo "Container rebuilt and running."
