#!/bin/bash
# Seed default rules if the volume is empty
if [ ! -f /root/.rtt/rules/default_rules.yaml ]; then
    cp /opt/rtt/rules/default_rules.yaml /root/.rtt/rules/default_rules.yaml
fi
mkdir -p /root/.rtt/rules/llm_generated /root/.rtt/diffs/staging
# Ensure log files exist (names resolved via RTT path convention)
for _logname in commands alerts diffs; do
    touch /root/.rtt/logs/"${_logname}.jsonl"
done
# Keep container alive
exec tail -f /dev/null
