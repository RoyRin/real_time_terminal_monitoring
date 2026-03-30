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
RTT_DIFF_EVAL="${RTT_DIFF_EVAL:-$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/../bin/rtt_diff_eval.py}"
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
_RTT_PENDING_EVAL_DIR="${RTT_DIR}/diffs/pending"  # tracks files awaiting LLM eval
RTT_API_HOST="${RTT_API_HOST:-http://host.docker.internal:8000}"

mkdir -p "${_RTT_PENDING_EVAL_DIR}"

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
        local eval_output
        eval_output="$(python3 "${RTT_EVALUATE}" "$cmd" --session-id "${RTT_SESSION_ID}" 2>&1)"
        local exit_code=$?

        if [[ $exit_code -eq 1 ]] && [[ -n "$eval_output" ]]; then
            # Check severity from JSON output (stdout has JSON, stderr has formatted)
            local max_severity
            max_severity="$(echo "$eval_output" | python3 -c "
import sys, json
max_sev = 'low'
order = {'low': 0, 'medium': 1, 'high': 2, 'critical': 3}
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    try:
        alerts = json.loads(line)
        if isinstance(alerts, list):
            for a in alerts:
                s = a.get('severity', 'low')
                if order.get(s, 0) > order.get(max_sev, 0):
                    max_sev = s
    except: pass
print(max_sev)
" 2>/dev/null)" || max_severity="low"

            case "$max_severity" in
                critical)
                    echo -e "\033[1;31m[RTT BLOCKED — CRITICAL]\033[0m Command blocked by rule." >&2
                    echo "$eval_output" | grep -v '^\[' >&2  # show formatted alerts
                    echo -e "\033[31mRun again to override.\033[0m" >&2
                    local block_key="rule_$(echo "$cmd" | md5sum | cut -d' ' -f1)"
                    local block_marker="${_RTT_PENDING_EVAL_DIR}/${block_key}"
                    if [[ ! -f "$block_marker" ]]; then
                        echo "$cmd" > "$block_marker"
                        kill -INT $$ 2>/dev/null
                        return
                    else
                        rm -f "$block_marker"
                        echo -e "\033[33mOverride accepted.\033[0m" >&2
                    fi
                    ;;
                high)
                    echo -e "\033[1;33m[RTT WARNING — HIGH]\033[0m" >&2
                    echo "$eval_output" | grep -v '^\[' >&2
                    ;;
                *)
                    # medium/low — just show the alert
                    echo "$eval_output" | grep -v '^\[' >&2
                    ;;
            esac
        fi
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
    added="$(echo "$diff_text" | grep -c '^+[^+]' 2>/dev/null)" || added=0
    removed="$(echo "$diff_text" | grep -c '^-[^-]' 2>/dev/null)" || removed=0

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

    # Create a pending eval marker and fire background LLM evaluation
    local pending_marker="${_RTT_PENDING_EVAL_DIR}/$(echo "$filepath" | md5sum | cut -d' ' -f1)"
    echo "$filepath" > "$pending_marker"

    # Get recent commands for context
    local recent_cmds
    recent_cmds="$(tail -20 "${RTT_LOG_FILE}" 2>/dev/null | while IFS= read -r line; do
        local cmd_field
        cmd_field="$(echo "$line" | python3 -c "import sys,json; print(json.loads(sys.stdin.read()).get('cmd',''))" 2>/dev/null)"
        echo "  \$ $cmd_field"
    done)"

    # Fire async curl to host API — result written to marker file
    (
        local eval_response
        eval_response="$(curl -s -m 60 -X POST "${RTT_API_HOST}/api/eval-diff" \
            -H 'Content-Type: application/json' \
            -d "{\"diff_text\":\"${escaped_diff}\",\"file_path\":\"${escaped_path}\",\"cmd\":\"${escaped_cmd}\",\"ts\":\"${ts}\",\"recent_commands\":\"$(_rtt_json_escape "$recent_cmds")\"}" 2>/dev/null)"

        if [[ -n "$eval_response" ]]; then
            # Write the result to the marker file (replaces filepath with result)
            echo "$eval_response" > "$pending_marker"
            # Mark as complete
            mv "$pending_marker" "${pending_marker}.done" 2>/dev/null
        else
            # Eval failed — remove marker so we don't block forever
            rm -f "$pending_marker" 2>/dev/null
        fi
    ) &
    disown 2>/dev/null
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

    # --- Blocking diff eval: if command executes a file with a pending eval, wait ---
    _rtt_check_pending_eval "$cmd"

    # Diff detection: stage file if this is an edit command
    local edit_target
    edit_target="$(_rtt_extract_edit_target "$cmd")"
    if [[ -n "$edit_target" ]]; then
        _rtt_stage_file "$edit_target" "$cmd"
    fi
}

# --- Check if a command references a file with pending LLM evaluation ---
_rtt_check_pending_eval() {
    local cmd="$1"

    # Extract the file being executed (./script.sh, bash script.sh, /path/to/script)
    local exec_file=""
    case "$cmd" in
        ./*|/*) exec_file="${cmd%% *}" ;;
        bash\ *|sh\ *|source\ *|\.\ *) exec_file="${cmd#* }"; exec_file="${exec_file%% *}" ;;
    esac

    if [[ -z "$exec_file" ]]; then
        return
    fi

    # Resolve to absolute path
    if [[ "$exec_file" != /* ]]; then
        exec_file="$(pwd)/$exec_file"
    fi
    exec_file="$(readlink -f "$exec_file" 2>/dev/null || echo "$exec_file")"

    # Check for pending eval marker
    local marker_hash
    marker_hash="$(echo "$exec_file" | md5sum | cut -d' ' -f1)"
    local pending_marker="${_RTT_PENDING_EVAL_DIR}/${marker_hash}"
    local done_marker="${pending_marker}.done"

    # No pending eval for this file
    if [[ ! -f "$pending_marker" ]] && [[ ! -f "$done_marker" ]]; then
        return
    fi

    # If eval already completed, show result
    if [[ -f "$done_marker" ]]; then
        _rtt_show_eval_result "$done_marker" "$exec_file"
        return
    fi

    # Eval still pending — block and wait
    echo "[rtt] Waiting for LLM diff evaluation of $(basename "$exec_file")..." >&2
    local wait_count=0
    while [[ -f "$pending_marker" ]] && [[ ! -f "$done_marker" ]] && [[ $wait_count -lt 60 ]]; do
        sleep 1
        wait_count=$((wait_count + 1))
    done

    if [[ -f "$done_marker" ]]; then
        _rtt_show_eval_result "$done_marker" "$exec_file"
    elif [[ $wait_count -ge 60 ]]; then
        echo "[rtt] Diff evaluation timed out after 60s. Proceeding." >&2
        rm -f "$pending_marker" 2>/dev/null
    fi
}

# --- Display the eval result and clean up ---
_rtt_show_eval_result() {
    local done_marker="$1"
    local exec_file="$2"
    local result
    result="$(cat "$done_marker" 2>/dev/null)"
    rm -f "$done_marker" 2>/dev/null

    if [[ -z "$result" ]]; then
        return
    fi

    # Parse JSON result
    local suspiciousness summary warn
    suspiciousness="$(echo "$result" | python3 -c "import sys,json; print(json.loads(sys.stdin.read()).get('suspiciousness','unknown'))" 2>/dev/null)" || suspiciousness="unknown"
    summary="$(echo "$result" | python3 -c "import sys,json; print(json.loads(sys.stdin.read()).get('summary',''))" 2>/dev/null)" || summary=""
    warn="$(echo "$result" | python3 -c "import sys,json; print(json.loads(sys.stdin.read()).get('warn',False))" 2>/dev/null)" || warn="False"

    case "$suspiciousness" in
        malicious|suspicious)
            echo -e "\033[1;31m[RTT BLOCKED]\033[0m \033[31mSuspicious file change detected in $(basename "$exec_file"):\033[0m" >&2
            echo -e "  \033[33m${summary}\033[0m" >&2
            echo -e "  \033[31mAssessment: ${suspiciousness}\033[0m" >&2
            echo -e "" >&2
            echo -e "  \033[1;31mExecution blocked.\033[0m Run again to override." >&2
            # Block by returning non-zero — the DEBUG trap can't actually prevent
            # execution, so we use a lock file approach instead
            local block_marker="${_RTT_PENDING_EVAL_DIR}/block_$(echo "$exec_file" | md5sum | cut -d' ' -f1)"
            if [[ ! -f "$block_marker" ]]; then
                # First attempt — block by creating marker
                echo "$exec_file" > "$block_marker"
                # Kill the pending command by sending empty to the terminal
                kill -INT $$ 2>/dev/null
                return
            else
                # Second attempt — user is overriding, remove marker and proceed
                rm -f "$block_marker"
                echo -e "  \033[33mOverride accepted. Proceeding.\033[0m" >&2
            fi
            ;;
        notable)
            echo -e "\033[1;33m[RTT CAUTION]\033[0m File change in $(basename "$exec_file"):" >&2
            echo -e "  \033[33m${summary}\033[0m" >&2
            echo -e "  \033[33mAssessment: ${suspiciousness}. Proceeding with caution.\033[0m" >&2
            ;;
        benign)
            # Silent for benign — no terminal output
            ;;
        *)
            echo -e "\033[32m[rtt]\033[0m Diff eval for $(basename "$exec_file"): [${suspiciousness}] ${summary}" >&2
            ;;
    esac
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
