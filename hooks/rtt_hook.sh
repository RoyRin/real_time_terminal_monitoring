#!/usr/bin/env bash
# RTT - Real-Time Terminal command monitoring hook
# Source this file in your .bashrc: source /path/to/rtt_hook.sh
#
# Uses DEBUG trap for pre-exec logging/alerting and PROMPT_COMMAND for diff capture.
# Each bash session gets a unique session ID based on PID.

# Guard against double-sourcing
if [[ -n "$_RTT_LOADED" ]]; then
    return 0
fi
export _RTT_LOADED=1

# --- Configuration ---
# RTT_DIR: use env var override if set, else derive from HOME.
# RttPaths.export_env() exports RTT_DIR so the hook uses the Python-computed value.
: "${RTT_DIR:=${HOME}/.rtt}"
RTT_LOG_DIR="${RTT_DIR}/logs"
RTT_LOG_FILE="${RTT_LOG_DIR}/commands.jsonl"
RTT_DIFF_LOG="${RTT_LOG_DIR}/diffs.jsonl"
RTT_DIFF_STAGING="${RTT_DIR}/diffs/staging"
RTT_EVALUATE="${RTT_EVALUATE:-$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/../rtt/evaluate.py}"
RTT_SESSION_ID="${RTT_SESSION_ID:-$$}"
RTT_USER="$(whoami)"
RTT_TTY="$(tty 2>/dev/null | tr -d '\n' || echo unknown)"
RTT_API_HOST="${RTT_API_HOST:-http://host.docker.internal:8000}"

# Ensure directories exist
mkdir -p "${RTT_LOG_DIR}" "${RTT_DIFF_STAGING}"

# Internal state
_RTT_LAST_CMD=""
_RTT_IN_PROMPT=0
_RTT_DIFF_FILE=""
_RTT_DIFF_STAGED=""
_RTT_DIFF_EDIT_CMD=""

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

    local escaped_cmd escaped_cwd
    escaped_cmd="$(_rtt_json_escape "$cmd")"
    escaped_cwd="$(_rtt_json_escape "$cwd")"

    echo "{\"ts\":\"${ts}\",\"session_id\":\"${RTT_SESSION_ID}\",\"tty\":\"${RTT_TTY}\",\"user\":\"${RTT_USER}\",\"cwd\":\"${escaped_cwd}\",\"cmd\":\"${escaped_cmd}\"}" >> "${RTT_LOG_FILE}" 2>/dev/null
}

# --- Evaluate command against rules (alerts print to stderr) ---
_rtt_evaluate() {
    local cmd="$1"
    if [[ -x "$(command -v python3)" ]] && [[ -f "${RTT_EVALUATE}" ]]; then
        python3 "${RTT_EVALUATE}" "$cmd" --session-id "${RTT_SESSION_ID}" &>/dev/null
    fi
}

# --- Diff detection: extract target file from edit commands ---
_rtt_extract_edit_target() {
    local cmd="$1"
    local filepath=""

    case "$cmd" in
        vim\ *|vi\ *|nano\ *|emacs\ *|pico\ *)
            local args="${cmd#* }"
            for arg in $args; do
                case "$arg" in
                    -*|+*) continue ;;
                    *) filepath="$arg" ;;
                esac
            done
            ;;
        sed\ *-i*)
            filepath="${cmd##* }"
            ;;
        perl\ *-i*|perl\ *-pi*)
            filepath="${cmd##* }"
            ;;
        *)
            return 1
            ;;
    esac

    if [[ -z "$filepath" ]]; then
        return 1
    fi

    # Resolve to absolute path
    if [[ "$filepath" != /* ]]; then
        filepath="$(pwd)/$filepath"
    fi
    filepath="$(readlink -f "$filepath" 2>/dev/null || echo "$filepath")"

    printf '%s' "$filepath"
    return 0
}

# --- Diff detection: stage a file before editing ---
_rtt_stage_file() {
    local filepath="$1"
    local cmd="$2"

    local staged_name
    staged_name="$(echo "$filepath" | md5sum 2>/dev/null | cut -d' ' -f1)"
    local staged_path="${RTT_DIFF_STAGING}/${staged_name}"

    if [[ -f "$filepath" ]]; then
        # Skip > 1MB or binary
        local size
        size="$(wc -c < "$filepath" 2>/dev/null)"
        if [[ "$size" -gt 1048576 ]]; then
            return 1
        fi
        if file --mime-encoding "$filepath" 2>/dev/null | grep -q "binary"; then
            return 1
        fi
        cp "$filepath" "$staged_path" 2>/dev/null || return 1
    else
        > "$staged_path"
    fi

    _RTT_DIFF_FILE="$filepath"
    _RTT_DIFF_STAGED="$staged_path"
    _RTT_DIFF_EDIT_CMD="$cmd"
    return 0
}

# --- Diff detection: compute and log diff after editing ---
_rtt_process_diff() {
    if [[ -z "$_RTT_DIFF_STAGED" ]] || [[ -z "$_RTT_DIFF_FILE" ]]; then
        return
    fi

    local staged="$_RTT_DIFF_STAGED"
    local filepath="$_RTT_DIFF_FILE"
    local edit_cmd="$_RTT_DIFF_EDIT_CMD"

    _RTT_DIFF_FILE=""
    _RTT_DIFF_STAGED=""
    _RTT_DIFF_EDIT_CMD=""

    if [[ ! -f "$filepath" ]] && [[ ! -s "$staged" ]]; then
        rm -f "$staged"
        return
    fi

    local diff_text
    if [[ -f "$filepath" ]]; then
        diff_text="$(diff -u "$staged" "$filepath" 2>/dev/null)" || true
    else
        diff_text=""
    fi

    rm -f "$staged"

    if [[ -z "$diff_text" ]]; then
        return
    fi

    # Count lines
    local added removed
    added="$(echo "$diff_text" | grep -c '^+[^+]' 2>/dev/null)" || added=0
    removed="$(echo "$diff_text" | grep -c '^-[^-]' 2>/dev/null)" || removed=0

    # Truncate to 50KB
    if [[ ${#diff_text} -gt 51200 ]]; then
        diff_text="${diff_text:0:51200}... [truncated]"
    fi

    # Write JSONL entry
    local ts cwd escaped_cmd escaped_path escaped_diff escaped_cwd
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    cwd="$(pwd)"
    escaped_cmd="$(_rtt_json_escape "$edit_cmd")"
    escaped_path="$(_rtt_json_escape "$filepath")"
    escaped_diff="$(_rtt_json_escape "$diff_text")"
    escaped_cwd="$(_rtt_json_escape "$cwd")"

    echo "{\"ts\":\"${ts}\",\"session_id\":\"${RTT_SESSION_ID}\",\"user\":\"${RTT_USER}\",\"cwd\":\"${escaped_cwd}\",\"cmd\":\"${escaped_cmd}\",\"file_path\":\"${escaped_path}\",\"diff_lines_added\":${added},\"diff_lines_removed\":${removed},\"diff_text\":\"${escaped_diff}\",\"diff_summary\":null}" >> "${RTT_DIFF_LOG}" 2>/dev/null

    # Fire background LLM evaluation via web server (non-blocking)
    local recent_cmds
    recent_cmds="$(tail -20 "${RTT_LOG_FILE}" 2>/dev/null | while IFS= read -r line; do
        local cmd_field
        cmd_field="$(echo "$line" | python3 -c "import sys,json; print(json.loads(sys.stdin.read()).get('cmd',''))" 2>/dev/null)"
        echo "  \$ $cmd_field"
    done)"

    (
        curl -s -m 60 -X POST "${RTT_API_HOST}/api/eval-diff" \
            -H 'Content-Type: application/json' \
            -d "{\"diff_text\":\"${escaped_diff}\",\"file_path\":\"${escaped_path}\",\"cmd\":\"${escaped_cmd}\",\"ts\":\"${ts}\",\"recent_commands\":\"$(_rtt_json_escape "$recent_cmds")\"}" &>/dev/null
    ) &
    disown 2>/dev/null
}

# --- DEBUG trap: fires before each command execution ---
_rtt_preexec() {
    if [[ "$_RTT_IN_PROMPT" -eq 1 ]]; then
        return
    fi

    local cmd="${BASH_COMMAND}"

    # Skip internal commands
    case "$cmd" in
        _rtt_*|_RTT_*) return ;;
        'PROMPT_COMMAND='*) return ;;
        'source '*rtt_hook*) return ;;
        *'[[ -z "$PROMPT_COMMAND" ]]'*) return ;;
        *'[[ "$PROMPT_COMMAND" != '*) return ;;
        'echo "[rtt]'*) return ;;
    esac

    _RTT_LAST_CMD="$cmd"

    # Log
    _rtt_log_command "$cmd"

    # Evaluate (alerts print to stderr)
    _rtt_evaluate "$cmd"

    # Stage file if this is an edit command
    local edit_target
    edit_target="$(_rtt_extract_edit_target "$cmd")"
    if [[ -n "$edit_target" ]]; then
        _rtt_stage_file "$edit_target" "$cmd"
    fi
}

# --- PROMPT_COMMAND: fires after each command completes ---
_rtt_postexec() {
    _RTT_IN_PROMPT=1
    _rtt_process_diff
    _RTT_IN_PROMPT=0
}

# --- Install hooks ---
trap '_rtt_preexec' DEBUG

if [[ -z "$PROMPT_COMMAND" ]]; then
    PROMPT_COMMAND="_rtt_postexec"
elif [[ "$PROMPT_COMMAND" != *"_rtt_postexec"* ]]; then
    PROMPT_COMMAND="_rtt_postexec;${PROMPT_COMMAND}"
fi

echo "[rtt] Terminal monitoring active (session: ${RTT_SESSION_ID})" >&2
