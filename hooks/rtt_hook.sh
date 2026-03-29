#!/usr/bin/env bash
# RTT - Real-Time Terminal command monitoring hook
# Source this file in your .bashrc: source /path/to/rtt_hook.sh
#
# Uses DEBUG trap for pre-exec alerting and PROMPT_COMMAND for reliable logging.
# Each bash session gets a unique session ID based on PID.

# Guard against double-sourcing
if [[ -n "$_RTT_LOADED" ]]; then
    return 0
fi
export _RTT_LOADED=1

# --- Configuration ---
RTT_DIR="${HOME}/.rtt"
RTT_LOG_DIR="${RTT_DIR}/logs"
RTT_LOG_FILE="${RTT_LOG_DIR}/commands.jsonl"
RTT_EVALUATE="${RTT_EVALUATE:-$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/../bin/rtt_evaluate.py}"
RTT_SESSION_ID="$$"
RTT_USER="$(whoami)"
RTT_TTY="$(tty 2>/dev/null | tr -d '\n' || echo unknown)"

# Ensure log directory exists
mkdir -p "${RTT_LOG_DIR}"

# Internal state
_RTT_LAST_CMD=""
_RTT_IN_PROMPT=0

# --- JSON escaping helper ---
_rtt_json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\t'/\\t}"
    s="${s//$'\r'/\\r}"
    printf '%s' "$s"
}

# --- Log a command to the central JSONL file ---
_rtt_log_command() {
    local cmd="$1"
    local ts
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    local cwd
    cwd="$(pwd)"

    local escaped_cmd
    escaped_cmd="$(_rtt_json_escape "$cmd")"
    local escaped_cwd
    escaped_cwd="$(_rtt_json_escape "$cwd")"

    local json_line="{\"ts\":\"${ts}\",\"session_id\":\"${RTT_SESSION_ID}\",\"tty\":\"${RTT_TTY}\",\"user\":\"${RTT_USER}\",\"cwd\":\"${escaped_cwd}\",\"cmd\":\"${escaped_cmd}\"}"

    echo "${json_line}" >> "${RTT_LOG_FILE}" 2>/dev/null
}

# --- Evaluate command against Tier 1 rules ---
_rtt_evaluate() {
    local cmd="$1"
    if [[ -x "$(command -v python3)" ]] && [[ -f "${RTT_EVALUATE}" ]]; then
        python3 "${RTT_EVALUATE}" "$cmd" --session-id "${RTT_SESSION_ID}" 2>&2
    fi
}

# --- DEBUG trap: fires before each command execution ---
_rtt_preexec() {
    # Skip if we're inside PROMPT_COMMAND execution
    if [[ "$_RTT_IN_PROMPT" -eq 1 ]]; then
        return
    fi

    # Get the command being executed
    local cmd="${BASH_COMMAND}"

    # Skip our own internal functions, setup commands, and PROMPT_COMMAND assignments
    case "$cmd" in
        _rtt_*|_RTT_*) return ;;
        'PROMPT_COMMAND='*) return ;;
        'source '*rtt_hook*) return ;;
        *'[[ -z "$PROMPT_COMMAND" ]]'*) return ;;
        *'[[ "$PROMPT_COMMAND" != '*) return ;;
        'echo "[rtt]'*) return ;;
    esac

    # Store for dedup in PROMPT_COMMAND
    _RTT_LAST_CMD="$cmd"

    # Log the command
    _rtt_log_command "$cmd"

    # Run Tier 1 evaluation (alerts print to stderr)
    _rtt_evaluate "$cmd"
}

# --- PROMPT_COMMAND: fires after each command completes ---
_rtt_postexec() {
    _RTT_IN_PROMPT=1

    # We could do post-exec analysis here (e.g., check exit codes)
    # For now, all logging/alerting happens in preexec

    _RTT_IN_PROMPT=0
}

# --- Install hooks ---
trap '_rtt_preexec' DEBUG

# Append to PROMPT_COMMAND without clobbering existing ones
if [[ -z "$PROMPT_COMMAND" ]]; then
    PROMPT_COMMAND="_rtt_postexec"
elif [[ "$PROMPT_COMMAND" != *"_rtt_postexec"* ]]; then
    PROMPT_COMMAND="_rtt_postexec;${PROMPT_COMMAND}"
fi

# Startup message
echo "[rtt] Terminal monitoring active (session: ${RTT_SESSION_ID})" >&2
