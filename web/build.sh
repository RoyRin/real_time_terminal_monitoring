#!/usr/bin/env bash
# Rebuild the RTT sandbox container
set -euo pipefail
cd "$(dirname "$0")"
docker compose up -d --build
echo "Container rebuilt and running."
