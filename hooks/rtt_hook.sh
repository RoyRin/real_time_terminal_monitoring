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
RTT_DIFF_LOG="${RTT_LOG_DIR}/diffs.jsonl"
RTT_DIFF_STAGING="${RTT_DIR}/diffs/staging"
RTT_EVALUATE="${RTT_EVALUATE:-$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/../bin/rtt_evaluate.py}"
RTT_SESSION_ID="$$"
RTT_USER="$(whoami)"
RTT_TTY="$(tty 2>/dev/null | tr -d '\n' || echo unknown)"

# Ensure directories exist
mkdir -p "${RTT_LOG_DIR}" "${RTT_DIFF_STAGING}"

# Internal state
_RTT_LAST_CMD=""
_RTT_IN_PROMPT=0
_RTT_DIFF_FILE=""        # file being edited (absolute path)
_RTT_DIFF_STAGED=""      # path to pre-edit copy in staging
_RTT_DIFF_EDIT_CMD=""    # the edit command that triggered staging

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

# --- Diff detection: extract target file from edit commands ---
_rtt_extract_edit_target() {
    local cmd="$1"
    local tool=""
    local filepath=""

    # Detect the editing tool
    case "$cmd" in
        vim\ *|vi\ *|nano\ *|emacs\ *|pico\ *)
            tool="${cmd%% *}"
            # Extract last argument that doesn't start with - or +
            local args="${cmd#* }"
            filepath=""
            for arg in $args; do
                case "$arg" in
                    -*|+*) continue ;;
                    *) filepath="$arg" ;;
                esac
            done
            ;;
        sed\ *-i*)
            tool="sed"
            # Last argument is the file
            filepath="${cmd##* }"
            ;;
        perl\ *-i*|perl\ *-pi*)
            tool="perl"
            filepath="${cmd##* }"
            ;;
        *)
            return 1
            ;;
    esac

    # No file found
    if [[ -z "$filepath" ]]; then
        return 1
    fi

    # Resolve to absolute path
    if [[ "$filepath" != /* ]]; then
        filepath="$(pwd)/$filepath"
    fi

    # Clean up path (remove . and ..)
    filepath="$(readlink -f "$filepath" 2>/dev/null || echo "$filepath")"

    printf '%s' "$filepath"
    return 0
}

# --- Diff detection: stage a file before editing ---
_rtt_stage_file() {
    local filepath="$1"
    local cmd="$2"

    # Skip if file doesn't exist (will be a new file — stage empty)
    local staged_name
    staged_name="$(echo "$filepath" | md5sum 2>/dev/null | cut -d' ' -f1 || echo "$filepath" | md5 -q 2>/dev/null)"
    local staged_path="${RTT_DIFF_STAGING}/${staged_name}"

    if [[ -f "$filepath" ]]; then
        # Check file size (skip > 1MB)
        local size
        size="$(wc -c < "$filepath" 2>/dev/null)"
        if [[ "$size" -gt 1048576 ]]; then
            return 1
        fi

        # Check if binary
        if file --mime-encoding "$filepath" 2>/dev/null | grep -q "binary"; then
            return 1
        fi

        cp "$filepath" "$staged_path" 2>/dev/null || return 1
    else
        # New file — stage an empty file
        > "$staged_path"
    fi

    _RTT_DIFF_FILE="$filepath"
    _RTT_DIFF_STAGED="$staged_path"
    _RTT_DIFF_EDIT_CMD="$cmd"
    return 0
}

# --- Diff detection: compute and log diff after editing ---
_rtt_process_diff() {
    # Skip if no staged file
    if [[ -z "$_RTT_DIFF_STAGED" ]] || [[ -z "$_RTT_DIFF_FILE" ]]; then
        return
    fi

    local staged="$_RTT_DIFF_STAGED"
    local filepath="$_RTT_DIFF_FILE"
    local edit_cmd="$_RTT_DIFF_EDIT_CMD"

    # Clear state immediately to prevent re-processing
    _RTT_DIFF_FILE=""
    _RTT_DIFF_STAGED=""
    _RTT_DIFF_EDIT_CMD=""

    # If file doesn't exist after edit, skip (editor quit without creating)
    if [[ ! -f "$filepath" ]] && [[ ! -s "$staged" ]]; then
        rm -f "$staged"
        return
    fi

    # Compute diff
    local diff_text
    if [[ -f "$filepath" ]]; then
        diff_text="$(diff -u "$staged" "$filepath" 2>/dev/null)" || true
    else
        diff_text=""
    fi

    # Clean up staging
    rm -f "$staged"

    # Skip if no changes
    if [[ -z "$diff_text" ]]; then
        return
    fi

    # Count added/removed lines (exclude diff headers)
    local added removed
    added="$(echo "$diff_text" | grep -c '^+[^+]' 2>/dev/null || echo 0)"
    removed="$(echo "$diff_text" | grep -c '^-[^-]' 2>/dev/null || echo 0)"

    # Truncate diff_text to 50KB
    if [[ ${#diff_text} -gt 51200 ]]; then
        diff_text="${diff_text:0:51200}... [truncated]"
    fi

    # Write JSONL entry
    local ts
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    local cwd
    cwd="$(pwd)"

    local escaped_cmd escaped_path escaped_diff escaped_cwd
    escaped_cmd="$(_rtt_json_escape "$edit_cmd")"
    escaped_path="$(_rtt_json_escape "$filepath")"
    escaped_diff="$(_rtt_json_escape "$diff_text")"
    escaped_cwd="$(_rtt_json_escape "$cwd")"

    local json_line="{\"ts\":\"${ts}\",\"session_id\":\"${RTT_SESSION_ID}\",\"user\":\"${RTT_USER}\",\"cwd\":\"${escaped_cwd}\",\"cmd\":\"${escaped_cmd}\",\"file_path\":\"${escaped_path}\",\"diff_lines_added\":${added},\"diff_lines_removed\":${removed},\"diff_text\":\"${escaped_diff}\",\"diff_summary\":null}"

    echo "${json_line}" >> "${RTT_DIFF_LOG}" 2>/dev/null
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

    # Diff detection: stage file if this is an edit command
    local edit_target
    edit_target="$(_rtt_extract_edit_target "$cmd")"
    if [[ -n "$edit_target" ]]; then
        _rtt_stage_file "$edit_target" "$cmd"
    fi
}

# --- PROMPT_COMMAND: fires after each command completes ---
_rtt_postexec() {
    _RTT_IN_PROMPT=1

    # Process any pending file diff
    _rtt_process_diff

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
