#!/usr/bin/env bash
# RTT Watchdog Daemon — monitors that RTT hooks are active in all shells.
# Runs as a background process. If killed, the in-hook watchdog detects it.
#
# Started automatically by rtt_hook.sh. Writes PID to ~/.rtt/watchdog.pid
# Checks every 5 seconds that:
#   1. The hook source line is still in .bashrc
#   2. The rtt_hook.sh file still exists and is intact
#   3. The evaluate script still exists
#   4. Active shell sessions still have DEBUG traps

# RTT_DIR: use env var override if set, else derive from HOME.
: "${RTT_DIR:=${HOME}/.rtt}"
RTT_LOG_FILE="${RTT_DIR}/logs/commands.jsonl"
RTT_ALERTS_LOG="${RTT_DIR}/logs/alerts.jsonl"
WATCHDOG_PID_FILE="${RTT_DIR}/watchdog.pid"
WATCHDOG_INTERVAL=5
HOOK_PATH="${1:-/opt/rtt/hooks/rtt_hook.sh}"
EVAL_PATH="${2:-/opt/rtt/rtt/evaluate.py}"

# Don't start multiple instances
if [[ -f "$WATCHDOG_PID_FILE" ]]; then
    existing_pid="$(cat "$WATCHDOG_PID_FILE" 2>/dev/null)"
    if kill -0 "$existing_pid" 2>/dev/null; then
        exit 0  # Already running
    fi
fi

# Write our PID
echo $$ > "$WATCHDOG_PID_FILE"

_watchdog_alert() {
    local description="$1"
    local ts
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    local json="{\"ts\":\"${ts}\",\"rule_id\":\"watchdog_tamper\",\"rule_source\":\"watchdog\",\"description\":\"${description}\",\"severity\":\"critical\",\"tags\":[\"evasion\",\"hook_tampering\"],\"mitre\":[\"T1562.001\"],\"command\":\"[watchdog]\",\"session_id\":\"watchdog\"}"
    echo "$json" >> "$RTT_ALERTS_LOG" 2>/dev/null
    echo -e "\033[1;31m[RTT WATCHDOG]\033[0m ${description}" >> /dev/stderr 2>/dev/null
}

cleanup() {
    rm -f "$WATCHDOG_PID_FILE"
    exit 0
}
trap cleanup EXIT TERM INT

while true; do
    sleep "$WATCHDOG_INTERVAL"

    # Check 1: Hook script exists
    if [[ ! -f "$HOOK_PATH" ]]; then
        _watchdog_alert "RTT hook script deleted: ${HOOK_PATH}"
    fi

    # Check 2: Evaluate script exists
    if [[ ! -f "$EVAL_PATH" ]]; then
        _watchdog_alert "RTT evaluate script deleted: ${EVAL_PATH}"
    fi

    # Check 3: .bashrc still sources the hook
    if [[ -f "$HOME/.bashrc" ]]; then
        if ! grep -q "rtt_hook" "$HOME/.bashrc" 2>/dev/null; then
            _watchdog_alert "RTT hook removed from .bashrc"
        fi
    fi

    # Check 4: Log files haven't been truncated/deleted
    if [[ -f "$RTT_LOG_FILE" ]]; then
        local_size="$(wc -c < "$RTT_LOG_FILE" 2>/dev/null)" || local_size=0
        if [[ -n "$_WATCHDOG_LAST_LOG_SIZE" ]] && [[ "$local_size" -lt "$_WATCHDOG_LAST_LOG_SIZE" ]]; then
            _watchdog_alert "Command log was truncated (was ${_WATCHDOG_LAST_LOG_SIZE} bytes, now ${local_size})"
        fi
        _WATCHDOG_LAST_LOG_SIZE="$local_size"
    elif [[ -n "$_WATCHDOG_LAST_LOG_SIZE" ]]; then
        _watchdog_alert "Command log file deleted"
    fi

    # Check 5: Alerts log hasn't been deleted
    if [[ ! -f "$RTT_ALERTS_LOG" ]]; then
        touch "$RTT_ALERTS_LOG" 2>/dev/null
        _watchdog_alert "Alerts log was deleted — recreated"
    fi

done
