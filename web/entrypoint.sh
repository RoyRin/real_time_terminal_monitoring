#!/bin/bash
# Seed default rules if the volume is empty
if [ ! -f /root/.rtt/rules/default_rules.yaml ]; then
    cp /opt/rtt/rules/default_rules.yaml /root/.rtt/rules/default_rules.yaml
fi
mkdir -p /root/.rtt/rules/llm_generated /root/.rtt/diffs/staging
touch /root/.rtt/logs/commands.jsonl /root/.rtt/logs/alerts.jsonl /root/.rtt/logs/diffs.jsonl
# Keep container alive
exec tail -f /dev/null
