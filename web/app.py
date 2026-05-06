#!/usr/bin/env python3
"""RTT Web App: Browser-based monitored terminal + live alert dashboard.

Provides:
- xterm.js terminal connected to a Docker container with RTT installed
- Real-time alert and command streaming via websocket
"""

import asyncio
import fcntl
import json
import os
import pty
import signal
import struct
import subprocess
import sys
import termios
from pathlib import Path

import yaml
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

# Add project root to path for utils
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

app = FastAPI(title="RTT Web Dashboard")

CONTAINER_NAME = "rtt-sandbox"
STATIC_DIR = Path(__file__).parent / "static"
LOCAL_MODE = os.environ.get("RTT_LOCAL_MODE", "").lower() in ("1", "true", "yes")
from rtt.contracts import RttPaths as _RttPaths, DiffEvent, Verdict
from pydantic import ValidationError
_rtt_paths = _RttPaths.from_env()
_rtt_dir = str(_rtt_paths.rtt_dir)


def _run_cmd(cmd_parts, **kwargs):
    """Run a command locally or in the container depending on mode."""
    if LOCAL_MODE:
        # cmd_parts starts with ["docker", "exec", CONTAINER_NAME, ...]
        # strip the docker prefix and run locally
        if cmd_parts[:3] == ["docker", "exec", CONTAINER_NAME]:
            local_cmd = cmd_parts[3:]
        elif len(cmd_parts) >= 4 and cmd_parts[0] == "docker" and cmd_parts[1] == "exec":
            local_cmd = cmd_parts[3:]
        else:
            local_cmd = cmd_parts
        return subprocess.run(local_cmd, **kwargs)
    else:
        return subprocess.run(cmd_parts, **kwargs)


def _tail_cmd(filepath):
    """Return the command to tail a file (local or in container)."""
    if LOCAL_MODE:
        return ["tail", "-n", "50", "-f", filepath]
    else:
        return ["docker", "exec", CONTAINER_NAME, "tail", "-n", "50", "-f", filepath]


def _rtt_log_path(filename):
    """Return the log path (local or container path)."""
    if LOCAL_MODE:
        return os.path.join(_rtt_dir, "logs", filename)
    else:
        return f"/root/.rtt/logs/{filename}"


def _read_container_file(container_path):
    """Read a file from the container or locally."""
    if LOCAL_MODE:
        # Map container paths to local paths
        local_path = container_path.replace("/root/.rtt", _rtt_dir)
        try:
            with open(local_path) as f:
                return f.read()
        except (FileNotFoundError, IOError):
            return ""
    else:
        result = subprocess.run(
            ["docker", "exec", CONTAINER_NAME, "cat", container_path],
            capture_output=True, text=True,
        )
        return result.stdout if result.returncode == 0 else ""


def _write_container_file(container_path, content):
    """Write content to a file in the container or locally."""
    if LOCAL_MODE:
        local_path = container_path.replace("/root/.rtt", _rtt_dir)
        os.makedirs(os.path.dirname(local_path), exist_ok=True)
        with open(local_path, "w") as f:
            f.write(content)
    else:
        subprocess.run(
            ["docker", "exec", CONTAINER_NAME, "bash", "-c",
             f"cat > {container_path} << 'RULEEOF'\n{content}RULEEOF"],
            capture_output=True, text=True,
        )


def _append_container_file(container_path, content):
    """Append content to a file in the container or locally."""
    if LOCAL_MODE:
        local_path = container_path.replace("/root/.rtt", _rtt_dir)
        os.makedirs(os.path.dirname(local_path), exist_ok=True)
        with open(local_path, "a") as f:
            f.write(content)
    else:
        subprocess.run(
            ["docker", "exec", CONTAINER_NAME, "bash", "-c",
             f"cat >> {container_path} << 'RULEEOF'\n{content}RULEEOF"],
            capture_output=True, text=True,
        )


def _list_container_files(container_dir, pattern="*.yaml"):
    """List files in the container or locally."""
    if LOCAL_MODE:
        import glob
        local_dir = container_dir.replace("/root/.rtt", _rtt_dir)
        return glob.glob(os.path.join(local_dir, "**", pattern), recursive=True)
    else:
        result = subprocess.run(
            ["docker", "exec", CONTAINER_NAME, "bash", "-c",
             f"find {container_dir} -name '{pattern}' -type f"],
            capture_output=True, text=True,
        )
        return [f.strip() for f in result.stdout.strip().split("\n") if f.strip()]


def _rm_container_file(container_path):
    """Remove a file in the container or locally."""
    if LOCAL_MODE:
        local_path = container_path.replace("/root/.rtt", _rtt_dir)
        try:
            os.remove(local_path)
        except FileNotFoundError:
            pass
    else:
        subprocess.run(
            ["docker", "exec", CONTAINER_NAME, "rm", container_path],
            capture_output=True, text=True,
        )


# ---------------------------------------------------------------------------
# Event Broadcaster — tails JSONL logs inside the container, broadcasts to WS
# ---------------------------------------------------------------------------

class EventBroadcaster:
    def __init__(self):
        self.clients: set[WebSocket] = set()
        self._tasks: list[asyncio.Task] = []

    async def start(self):
        self._tasks.append(asyncio.create_task(self._tail("commands")))
        self._tasks.append(asyncio.create_task(self._tail("alerts")))
        self._tasks.append(asyncio.create_task(self._tail("diffs")))

    async def stop(self):
        for t in self._tasks:
            t.cancel()

    async def _tail(self, file_type: str):
        path = _rtt_log_path(f"{file_type}.jsonl")
        type_map = {"alerts": "alert", "commands": "command", "diffs": "diff"}
        event_type = type_map.get(file_type, file_type)

        while True:
            try:
                cmd = _tail_cmd(path)
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                async for line in proc.stdout:
                    text = line.decode().strip()
                    if not text:
                        continue
                    try:
                        data = json.loads(text)
                    except json.JSONDecodeError:
                        continue

                    # Diff evaluation is handled by /api/eval-diff (called by hook via curl)
                    # Don't auto-evaluate here to avoid duplicate alerts

                    msg = json.dumps({"type": event_type, "data": data})
                    dead = set()
                    for ws in list(self.clients):
                        try:
                            await ws.send_text(msg)
                        except Exception:
                            dead.add(ws)
                    self.clients -= dead

                await proc.wait()
            except asyncio.CancelledError:
                break
            except Exception as e:
                print(f"[broadcaster] {file_type} tail error: {e}", file=sys.stderr)
                await asyncio.sleep(2)

    async def _evaluate_diff(self, diff_data):
        """Background LLM evaluation of a file diff."""
        try:
            from rtt.utils.llm_api import anthropic_completion

            diff_text = diff_data.get("diff_text", "")
            if len(diff_text) > 5000:
                diff_text = diff_text[:5000] + "\n... [truncated]"

            # Load recent commands for context
            cmd_content = _read_container_file("/root/.rtt/logs/commands.jsonl")
            cmd_context = ""
            if cmd_content:
                for line in cmd_content.strip().split("\n")[-20:]:
                    try:
                        c = json.loads(line)
                        cmd_context += f"  [{c.get('ts', '?')}] $ {c.get('cmd', '?')}\n"
                    except json.JSONDecodeError:
                        pass

            prompt = f"""## File Edit

File: {diff_data.get('file_path', 'unknown')}
Command: {diff_data.get('cmd', 'unknown')}
Lines added: {diff_data.get('diff_lines_added', 0)}, removed: {diff_data.get('diff_lines_removed', 0)}

```diff
{diff_text}
```

## Recent Command Context

{cmd_context or 'No recent commands.'}

Assess this file change."""

            system = (
                "You are a security analyst for a DEFENSIVE terminal monitoring system. "
                "A user just edited a file. Assess whether the change is suspicious.\n\n"
                "Respond with ONLY a JSON object:\n"
                '{"summary": "one sentence", "suspiciousness": "benign|notable|suspicious|malicious", '
                '"reasoning": "one sentence", "warn": false}\n\n'
                'Set "warn" to true ONLY for suspicious or malicious changes. '
                "Most edits are benign — be calibrated."
            )

            loop = asyncio.get_event_loop()
            response = await loop.run_in_executor(None, lambda: anthropic_completion(
                prompt=prompt,
                model="claude-sonnet-4-5-20250929",
                max_tokens=512,
                temperature=0.2,
                system=system,
                prefill="{",
            ))

            result = json.loads(response)
            flag = result.get("suspiciousness", "benign")
            summary = result.get("summary", "No summary")
            summary_text = f"[{flag}] {summary}"

            # Update diffs.jsonl
            diffs_content = _read_container_file("/root/.rtt/logs/diffs.jsonl")
            if diffs_content:
                lines = diffs_content.strip().split("\n")
                updated_lines = []
                for line in lines:
                    try:
                        entry = json.loads(line)
                        if (entry.get("ts") == diff_data.get("ts") and
                                entry.get("file_path") == diff_data.get("file_path") and
                                entry.get("diff_summary") is None):
                            entry["diff_summary"] = summary_text
                        updated_lines.append(json.dumps(entry))
                    except json.JSONDecodeError:
                        updated_lines.append(line)

                _write_container_file("/root/.rtt/logs/diffs.jsonl",
                                     "\n".join(updated_lines) + "\n")

            # Broadcast the summary update to all clients
            update_msg = json.dumps({
                "type": "diff_summary",
                "data": {
                    "file_path": diff_data.get("file_path"),
                    "ts": diff_data.get("ts"),
                    "summary": summary_text,
                    "suspiciousness": flag,
                    "warn": result.get("warn", False),
                    "reasoning": result.get("reasoning", ""),
                }
            })
            dead = set()
            for ws in list(self.clients):
                try:
                    await ws.send_text(update_msg)
                except Exception:
                    dead.add(ws)
            self.clients -= dead

            print(f"[diff-eval] {diff_data.get('file_path', '?')}: [{flag}] {summary}",
                  file=sys.stderr)

        except Exception as e:
            print(f"[diff-eval] Error: {e}", file=sys.stderr)


broadcaster = EventBroadcaster()


# ---------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------

@app.on_event("startup")
async def startup():
    if LOCAL_MODE:
        # Ensure RTT directories exist
        os.makedirs(os.path.join(_rtt_dir, "logs"), exist_ok=True)
        os.makedirs(os.path.join(_rtt_dir, "rules", "arena_generated"), exist_ok=True)
        os.makedirs(os.path.join(_rtt_dir, "diffs", "staging"), exist_ok=True)
        for f in ["commands.jsonl", "alerts.jsonl", "diffs.jsonl"]:
            p = os.path.join(_rtt_dir, "logs", f)
            if not os.path.exists(p):
                open(p, "w").close()
        print(f"[startup] Local mode — monitoring ~/.rtt/", file=sys.stderr)
    else:
        # Ensure container is running
        result = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", CONTAINER_NAME],
            capture_output=True, text=True,
        )
        if result.stdout.strip() != "true":
            print(f"[startup] Container '{CONTAINER_NAME}' not running. "
                  f"Run: cd web && docker compose up -d", file=sys.stderr)
            sys.exit(1)

    await broadcaster.start()
    print("[startup] Event broadcaster started", file=sys.stderr)


@app.on_event("shutdown")
async def shutdown():
    await broadcaster.stop()


# ---------------------------------------------------------------------------
# Static files
# ---------------------------------------------------------------------------

@app.get("/")
async def index():
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ---------------------------------------------------------------------------
# Terminal WebSocket — PTY bridge to docker exec
# ---------------------------------------------------------------------------

def _open_docker_shell(rows=24, cols=80):
    """Spawn docker exec with a real PTY using openpty + Popen.

    The key trick: we pass the slave fd as stdin/stdout/stderr to the subprocess,
    and use `script` (macOS: script -q /dev/null) to force PTY allocation so
    bash inside the container gets a real terminal.
    Returns (master_fd, subprocess.Popen).
    """
    master_fd, slave_fd = pty.openpty()

    # Set terminal size on the master before spawning
    winsize = struct.pack("HHHH", rows, cols, 0, 0)
    fcntl.ioctl(master_fd, termios.TIOCSWINSZ, winsize)

    import platform
    if LOCAL_MODE:
        # Local mode: spawn bash directly with RTT hook sourced
        hook_path = str(PROJECT_ROOT / "hooks" / "rtt_hook.sh")
        cmd = ["bash", "--rcfile", hook_path, "-i"]
    elif platform.system() == "Darwin":
        cmd = ["script", "-q", "/dev/null",
               "docker", "exec", "-it", CONTAINER_NAME, "bash", "-l"]
    else:
        cmd = ["script", "-qc",
               f"docker exec -it {CONTAINER_NAME} bash -l", "/dev/null"]

    proc = subprocess.Popen(
        cmd,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        close_fds=True,
        preexec_fn=os.setsid,
    )
    os.close(slave_fd)
    return master_fd, proc


@app.websocket("/ws/terminal")
async def terminal_ws(websocket: WebSocket):
    await websocket.accept()

    loop = asyncio.get_event_loop()
    master_fd, proc = await loop.run_in_executor(None, _open_docker_shell)

    async def read_pty():
        """Read from PTY master, send to websocket."""
        try:
            while proc.poll() is None:
                try:
                    data = await loop.run_in_executor(None, os.read, master_fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                await websocket.send_bytes(data)
        except WebSocketDisconnect:
            pass

    async def write_pty():
        """Read from websocket, write to PTY master. Pure passthrough."""
        try:
            while proc.poll() is None:
                msg = await websocket.receive()
                if msg.get("type") == "websocket.disconnect":
                    break
                if "bytes" in msg:
                    os.write(master_fd, msg["bytes"])
                elif "text" in msg:
                    text = msg["text"]
                    try:
                        data = json.loads(text)
                        if data.get("type") == "resize":
                            rows = data.get("rows", 24)
                            cols = data.get("cols", 80)
                            winsize = struct.pack("HHHH", rows, cols, 0, 0)
                            fcntl.ioctl(master_fd, termios.TIOCSWINSZ, winsize)
                        elif "input" in data:
                            os.write(master_fd, data["input"].encode())
                    except (json.JSONDecodeError, ValueError):
                        os.write(master_fd, text.encode())
        except (OSError, WebSocketDisconnect):
            pass

    try:
        done, pending = await asyncio.wait(
            [asyncio.create_task(read_pty()), asyncio.create_task(write_pty())],
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Events WebSocket — subscribe to alert/command stream
# ---------------------------------------------------------------------------

@app.websocket("/ws/events")
async def events_ws(websocket: WebSocket):
    await websocket.accept()
    broadcaster.clients.add(websocket)
    try:
        while True:
            # Keep connection alive; client doesn't send meaningful data
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        broadcaster.clients.discard(websocket)


# ---------------------------------------------------------------------------
# API — rules listing and management
# ---------------------------------------------------------------------------

def _load_all_container_rules():
    """Load all YAML rules from the container or locally."""
    files = _list_container_files("/root/.rtt/rules", "*.yaml")
    all_rules = []
    for f in files:
        content = _read_container_file(f)
        if content:
            try:
                rules = yaml.safe_load(content)
                if isinstance(rules, list):
                    all_rules.extend(rules)
            except yaml.YAMLError:
                pass
    return all_rules


@app.get("/api/rules")
async def get_rules():
    native_rules = _load_all_container_rules()
    if native_rules is None:
        native_rules = []

    # Mark native rules
    for r in native_rules:
        r["rule_source"] = "native"

    # Load Sigma rules
    sigma_rules = []
    try:
        from rtt.sigma import SigmaLoader
        for sigma_dir in [os.path.join(_rtt_dir, "sigma_rules"),
                          str(PROJECT_ROOT / "sigma_rules")]:
            if os.path.isdir(sigma_dir):
                loader = SigmaLoader(sigma_dir)
                loader.load()
                for sr in loader.rules:
                    sigma_rules.append({
                        "id": f"sigma_{sr.id[:8]}",
                        "description": sr.title,
                        "severity": sr.severity,
                        "tags": sr.tags,
                        "mitre": sr.mitre_techniques,
                        "rule_source": "sigma",
                        "sigma_level": sr.level,
                        "detection": sr.detection,
                        "falsepositives": sr.falsepositives,
                    })
    except ImportError:
        pass

    # Dedup sigma rules by ID
    seen = set()
    deduped_sigma = []
    for r in sigma_rules:
        if r["id"] not in seen:
            seen.add(r["id"])
            deduped_sigma.append(r)

    all_rules = native_rules + deduped_sigma
    return JSONResponse({"rules": all_rules, "count": len(all_rules)})


@app.post("/api/rules/add")
async def add_rule(request: Request):
    """Add a new rule to the container's custom rules file."""
    body = await request.json()
    rule = body.get("rule")
    if not rule or not isinstance(rule, dict):
        return JSONResponse({"error": "Missing 'rule' in body"}, status_code=400)

    # Validate required fields
    if "id" not in rule or "pattern" not in rule:
        return JSONResponse({"error": "Rule must have 'id' and 'pattern'"}, status_code=400)

    # Validate regex
    import re
    try:
        if rule.get("type") == "sequence":
            for p in rule.get("sequence_patterns", []):
                re.compile(p)
        else:
            re.compile(rule["pattern"])
    except re.error as e:
        return JSONResponse({"error": f"Invalid regex: {e}"}, status_code=400)

    # Append to custom_rules.yaml
    rule_yaml = yaml.dump([rule], default_flow_style=False)
    _append_container_file("/root/.rtt/rules/custom_rules.yaml", rule_yaml)
    return JSONResponse({"status": "ok", "rule": rule})


@app.post("/api/rules/add-yaml")
async def add_rule_yaml(request: Request):
    """Add rules from raw YAML text (used by the chat rule builder)."""
    body = await request.json()
    yaml_text = body.get("yaml_text", "")
    if not yaml_text:
        return JSONResponse({"error": "No YAML provided"}, status_code=400)

    try:
        rules = yaml.safe_load(yaml_text)
    except yaml.YAMLError as e:
        return JSONResponse({"error": f"Invalid YAML: {e}"}, status_code=400)

    # Handle single rule dict or list
    if isinstance(rules, dict):
        rules = [rules]
    if not isinstance(rules, list):
        return JSONResponse({"error": "YAML must be a rule or list of rules"}, status_code=400)

    import re
    added = []
    for rule in rules:
        if not isinstance(rule, dict) or "id" not in rule:
            continue
        # Validate regex
        try:
            if rule.get("type") == "sequence":
                for p in rule.get("sequence_patterns", []):
                    re.compile(p)
            elif "pattern" in rule:
                re.compile(rule["pattern"])
            else:
                continue
        except re.error as e:
            return JSONResponse({"error": f"Invalid regex in rule '{rule.get('id')}': {e}"}, status_code=400)
        added.append(rule)

    if not added:
        return JSONResponse({"error": "No valid rules found in YAML"}, status_code=400)

    # Append to custom_rules.yaml
    rule_yaml = yaml.dump(added, default_flow_style=False)
    _append_container_file("/root/.rtt/rules/custom_rules.yaml", rule_yaml)
    return JSONResponse({"status": "ok", "added": len(added), "rules": added})


@app.delete("/api/rules/{rule_id}")
async def delete_rule(rule_id: str):
    """Delete a rule by ID from all YAML files."""
    files = _list_container_files("/root/.rtt/rules", "*.yaml")
    found = False

    for filepath in files:
        content = _read_container_file(filepath)
        if not content:
            continue
        try:
            rules = yaml.safe_load(content)
        except yaml.YAMLError:
            continue
        if not isinstance(rules, list):
            continue

        original_len = len(rules)
        rules = [r for r in rules if not (isinstance(r, dict) and r.get("id") == rule_id)]

        if len(rules) < original_len:
            found = True
            if rules:
                _write_container_file(filepath, yaml.dump(rules, default_flow_style=False))
            else:
                _rm_container_file(filepath)

    if not found:
        return JSONResponse({"error": f"Rule '{rule_id}' not found"}, status_code=404)
    return JSONResponse({"status": "ok", "deleted": rule_id})


@app.put("/api/rules/{rule_id}")
async def update_rule(rule_id: str, request: Request):
    """Update a rule by ID. Replaces the rule in-place."""
    body = await request.json()
    updated_rule = body.get("rule")
    if not updated_rule or not isinstance(updated_rule, dict):
        return JSONResponse({"error": "Missing 'rule' in body"}, status_code=400)

    # Validate regex
    import re
    try:
        if updated_rule.get("type") == "sequence":
            for p in updated_rule.get("sequence_patterns", []):
                re.compile(p)
        elif "pattern" in updated_rule:
            re.compile(updated_rule["pattern"])
    except re.error as e:
        return JSONResponse({"error": f"Invalid regex: {e}"}, status_code=400)

    # Find and replace in yaml files
    files = _list_container_files("/root/.rtt/rules", "*.yaml")
    found = False

    for filepath in files:
        content = _read_container_file(filepath)
        if not content:
            continue
        try:
            rules = yaml.safe_load(content)
        except yaml.YAMLError:
            continue
        if not isinstance(rules, list):
            continue

        for i, r in enumerate(rules):
            if isinstance(r, dict) and r.get("id") == rule_id:
                rules[i] = updated_rule
                found = True
                break

        if found:
            _write_container_file(filepath, yaml.dump(rules, default_flow_style=False))
            break

    if not found:
        return JSONResponse({"error": f"Rule '{rule_id}' not found"}, status_code=404)
    return JSONResponse({"status": "ok", "rule": updated_rule})


# ---------------------------------------------------------------------------
# API — Diffs and Behavior Analysis
# ---------------------------------------------------------------------------

@app.get("/api/sessions")
async def get_sessions():
    """Return list of session IDs with command counts and time ranges."""
    content = _read_container_file("/root/.rtt/logs/commands.jsonl")
    sessions = {}
    for line in content.strip().split("\n"):
        if not line:
            continue
        try:
            entry = json.loads(line)
            sid = entry.get("session_id", "unknown")
            if sid not in sessions:
                sessions[sid] = {"id": sid, "count": 0, "first_ts": entry.get("ts", ""), "last_ts": entry.get("ts", "")}
            sessions[sid]["count"] += 1
            sessions[sid]["last_ts"] = entry.get("ts", "")
        except json.JSONDecodeError:
            continue

    return JSONResponse({"sessions": sorted(sessions.values(), key=lambda s: s["last_ts"], reverse=True)})


@app.get("/api/commands")
async def get_commands(session_id: str = None):
    """Return commands, optionally filtered by session."""
    content = _read_container_file("/root/.rtt/logs/commands.jsonl")
    commands = []
    for line in content.strip().split("\n"):
        if not line:
            continue
        try:
            entry = json.loads(line)
            if session_id and entry.get("session_id") != session_id:
                continue
            commands.append(entry)
        except json.JSONDecodeError:
            continue

    return JSONResponse({"commands": commands[-500:]})  # last 500


@app.get("/api/diffs")
async def get_diffs(hours: int = 24):
    """Return recent file diffs."""
    content = _read_container_file("/root/.rtt/logs/diffs.jsonl")
    from datetime import datetime, timedelta, timezone
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    diffs = []
    for line in content.strip().split("\n"):
        if not line:
            continue
        try:
            entry = json.loads(line)
            ts_str = entry.get("ts", "")
            ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            if ts >= cutoff:
                # Don't send full diff_text to frontend (can be huge)
                entry["diff_text_preview"] = (entry.get("diff_text", ""))[:500]
                if "diff_text" in entry:
                    del entry["diff_text"]
                diffs.append(entry)
        except (json.JSONDecodeError, ValueError):
            continue

    return JSONResponse({"diffs": diffs, "count": len(diffs)})


@app.post("/api/behavior")
async def behavior_analysis(request: Request):
    """Run behavior analysis on command logs + diffs + alerts."""
    body = await request.json()
    session_id = body.get("session_id")
    hours = body.get("hours", 24)

    def _load_container_jsonl(filename):
        content = _read_container_file(f"/root/.rtt/logs/{filename}")
        entries = []
        if content:
            from datetime import datetime as dt, timedelta, timezone
            cutoff = dt.now(timezone.utc) - timedelta(hours=hours)
            for line in content.strip().split("\n"):
                if not line:
                    continue
                try:
                    e = json.loads(line)
                    ts_str = e.get("ts", "")
                    ts = dt.fromisoformat(ts_str.replace("Z", "+00:00"))
                    if ts >= cutoff:
                        if session_id and e.get("session_id") != session_id:
                            continue
                        entries.append(e)
                except (json.JSONDecodeError, ValueError):
                    continue
        return entries

    commands = _load_container_jsonl("commands.jsonl")
    diffs = _load_container_jsonl("diffs.jsonl")
    alerts = _load_container_jsonl("alerts.jsonl")

    if not commands and not diffs and not alerts:
        return JSONResponse({"error": "No data found for the specified filters."})

    # Format for LLM
    def fmt_cmds(cmds):
        if not cmds:
            return "No commands recorded."
        lines = [f"  [{c.get('ts','?')}] ({c.get('cwd','?')}) $ {c.get('cmd','?')}" for c in cmds[-500:]]
        return "\n".join(lines)

    def fmt_diffs(ds):
        if not ds:
            return "No file changes recorded."
        parts = []
        for d in ds[-20:]:
            summary = d.get("diff_summary")
            if summary:
                detail = f"Summary: {summary}"
            else:
                dt_text = d.get("diff_text", "")[:500]
                detail = f"Diff: {dt_text}"
            parts.append(f"  [{d.get('ts','?')}] {d.get('cmd','?')} -> {d.get('file_path','?')}\n    +{d.get('diff_lines_added',0)} -{d.get('diff_lines_removed',0)} lines\n    {detail}")
        return "\n".join(parts)

    def fmt_alerts(als):
        if not als:
            return "No alerts fired."
        return "\n".join(f"  [{a.get('ts','?')}] [{a.get('severity','?').upper()}] {a.get('rule_id','?')}: {a.get('description','?')}\n    Command: {a.get('command','?')}" for a in als)

    session_label = f", session {session_id}" if session_id else f", last {hours}h"
    prompt = f"""## Command Log ({len(commands)} commands{session_label})

{fmt_cmds(commands)}

## File Changes ({len(diffs)} edits)

{fmt_diffs(diffs)}

## Security Alerts ({len(alerts)} fired)

{fmt_alerts(alerts)}

Produce the behavioral analysis as JSON."""

    # Include current rules so the LLM knows what's already covered
    current_rules = _load_all_container_rules()
    rules_context = ""
    if current_rules:
        rules_yaml = yaml.dump(current_rules, default_flow_style=False)
        rules_context = f"\n\n## Current Detection Rules\n\n```yaml\n{rules_yaml[:3000]}\n```"

    prompt += rules_context

    behavior_system = """\
You are a security analyst producing a behavioral profile of a terminal user \
session for a DEFENSIVE monitoring system. Respond with JSON containing:
- "summary": 2-4 sentence narrative
- "suspiciousness_score": integer 0-100 (0-20=normal, 21-40=unusual, 41-60=concerning, 61-80=suspicious, 81-100=malicious)
- "score_reasoning": one sentence explaining the score
- "connections": list of 0-5 objects with "description" and "relevance" (low/medium/high)
- "suggested_rules": list of 0-3 new YAML detection rules that would help catch suspicious patterns you observed that are NOT already covered by existing rules. Each rule must have: id, description, pattern (Python regex), severity, tags. Return an empty list if no new rules are needed.
Be calibrated: normal git/docker/python workflows score 0-10. \
Only suggest rules for patterns that genuinely warrant monitoring."""

    try:
        from rtt.utils.llm_api import anthropic_completion
        response = anthropic_completion(
            prompt=prompt,
            model="claude-sonnet-4-5-20250929",
            max_tokens=2048,
            temperature=0.3,
            system=behavior_system,
            prefill="{",
        )
        result = json.loads(response)
        result["metadata"] = {
            "commands_analyzed": len(commands),
            "diffs_analyzed": len(diffs),
            "alerts_analyzed": len(alerts),
        }
        return JSONResponse(result)
    except json.JSONDecodeError:
        return JSONResponse({"error": "Failed to parse LLM response"}, status_code=500)
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)


# ---------------------------------------------------------------------------
# API — Dataset labeling
# ---------------------------------------------------------------------------

@app.post("/api/dataset/label")
async def label_command(request: Request):
    """Add a labeled command to the dataset."""
    body = await request.json()
    cmd = body.get("command", "")
    label = body.get("label", "")
    source = body.get("source", "user_confirmed")
    context = body.get("context", "")
    rule_id = body.get("rule_id", "")

    if not cmd or label not in ("malicious", "benign"):
        return JSONResponse({"error": "Need 'command' and 'label' (malicious|benign)"}, status_code=400)

    # Write to dataset on the host side
    import os as _os
    dataset_dir = str(_rtt_paths.rtt_dir / "dataset")
    _os.makedirs(dataset_dir, exist_ok=True)
    dataset_file = _os.path.join(dataset_dir, "labeled_commands.jsonl")

    from datetime import datetime, timezone
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "cmd": cmd,
        "label": label,
        "source": source,
        "context": context,
        "rule_id": rule_id,
        "tags": [],
    }

    with open(dataset_file, "a") as f:
        f.write(json.dumps(entry) + "\n")

    return JSONResponse({"status": "ok", "label": label, "command": cmd})


@app.get("/api/dataset/stats")
async def dataset_stats():
    """Return dataset statistics."""
    dataset_file = str(_rtt_paths.rtt_dir / "dataset" / "labeled_commands.jsonl")
    if not os.path.exists(dataset_file):
        return JSONResponse({"total": 0, "malicious": 0, "benign": 0})

    malicious = benign = 0
    with open(dataset_file) as f:
        for line in f:
            try:
                e = json.loads(line.strip())
                if e.get("label") == "malicious":
                    malicious += 1
                else:
                    benign += 1
            except (json.JSONDecodeError, ValueError):
                pass

    return JSONResponse({"total": malicious + benign, "malicious": malicious, "benign": benign})


# ---------------------------------------------------------------------------
# API — False positive feedback + rule refinement
# ---------------------------------------------------------------------------

@app.post("/api/rules/{rule_id}/exclude")
async def add_exclusion(rule_id: str, request: Request):
    """Add an exclude_pattern to a rule to prevent a false positive."""
    body = await request.json()
    exclude_pattern = body.get("exclude_pattern", "")
    if not exclude_pattern:
        return JSONResponse({"error": "Missing exclude_pattern"}, status_code=400)

    import re as re_mod
    try:
        re_mod.compile(exclude_pattern)
    except re_mod.error as e:
        return JSONResponse({"error": f"Invalid regex: {e}"}, status_code=400)

    # Find the rule and add the exclusion
    files = _list_container_files("/root/.rtt/rules", "*.yaml")
    found = False

    for filepath in files:
        content = _read_container_file(filepath)
        if not content:
            continue
        try:
            rules = yaml.safe_load(content)
        except yaml.YAMLError:
            continue
        if not isinstance(rules, list):
            continue

        for r in rules:
            if isinstance(r, dict) and r.get("id") == rule_id:
                if "exclude_patterns" not in r:
                    r["exclude_patterns"] = []
                r["exclude_patterns"].append(exclude_pattern)
                found = True
                break

        if found:
            _write_container_file(filepath, yaml.dump(rules, default_flow_style=False))
            break

    if not found:
        return JSONResponse({"error": f"Rule '{rule_id}' not found"}, status_code=404)
    return JSONResponse({"status": "ok", "rule_id": rule_id, "exclude_pattern": exclude_pattern})


@app.post("/api/rules/refine")
async def refine_rule(request: Request):
    """LLM-assisted rule refinement given a false positive example."""
    body = await request.json()
    rule_id = body.get("rule_id", "")
    false_positive_cmd = body.get("command", "")
    context = body.get("context", "")

    if not rule_id or not false_positive_cmd:
        return JSONResponse({"error": "Missing rule_id or command"}, status_code=400)

    # Load the current rule
    current_rules = _load_all_container_rules() or []
    target_rule = None
    for r in current_rules:
        if isinstance(r, dict) and r.get("id") == rule_id:
            target_rule = r
            break

    if not target_rule:
        return JSONResponse({"error": f"Rule '{rule_id}' not found"}, status_code=404)

    prompt = f"""## False Positive Report

A detection rule triggered incorrectly on a benign command. Help refine the rule to exclude this case without weakening detection of real threats.

### Current Rule
```yaml
{yaml.dump([target_rule], default_flow_style=False)}
```

### False Positive Command
```
{false_positive_cmd}
```

### User Context
{context or 'No additional context provided.'}

### Instructions

Provide two options:

1. **Exclusion pattern**: A Python regex that matches this specific false positive case (to add to `exclude_patterns` list). Should be narrow enough to only exclude this type of benign command.

2. **Refined rule**: An updated version of the full rule with a more precise `pattern` regex that still catches real threats but avoids this false positive.

Respond with JSON:
{{
    "exclude_pattern": "regex that matches the false positive",
    "exclude_explanation": "why this exclusion is safe",
    "refined_rule": {{full updated rule as object}},
    "refined_explanation": "what changed in the pattern and why"
}}"""

    try:
        from rtt.utils.llm_api import anthropic_completion

        system = (
            "You are a detection rule engineer for a DEFENSIVE terminal monitoring system. "
            "Help refine rules to reduce false positives without weakening real threat detection. "
            "Respond with ONLY valid JSON."
        )

        loop = asyncio.get_event_loop()
        response = await loop.run_in_executor(None, lambda: anthropic_completion(
            prompt=prompt,
            model="claude-sonnet-4-5-20250929",
            max_tokens=1024,
            temperature=0.2,
            system=system,
            prefill="{",
        ))

        result = json.loads(response)
        return JSONResponse(result)
    except json.JSONDecodeError:
        return JSONResponse({"error": "Failed to parse LLM response"}, status_code=500)
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)


# ---------------------------------------------------------------------------
# API — Synchronous diff evaluation (called by bash hook via curl)
# ---------------------------------------------------------------------------

DIFF_EVAL_SYSTEM = (
    "You are a security analyst for a DEFENSIVE terminal monitoring system. "
    "A user just edited a file. Assess whether the change is suspicious.\n\n"
    "Respond with ONLY a JSON object:\n"
    '{"summary": "one sentence", "suspiciousness": "benign|notable|suspicious|malicious", '
    '"reasoning": "one sentence", "warn": false}\n\n'
    'Set "warn" to true ONLY for "suspicious" or "malicious" changes. '
    "Most edits are benign — be calibrated."
)


@app.post("/api/eval-diff")
async def eval_diff_sync(request: Request):
    """Synchronous diff evaluation — blocks until LLM responds.

    Called by the bash hook (via curl) when a user tries to execute
    a file that was recently edited. Returns the LLM assessment.

    The POST body must be a valid DiffEvent. Malformed input returns 422.
    """
    raw_body = await request.json()
    try:
        diff_event = DiffEvent.model_validate(raw_body)
    except ValidationError as e:
        return JSONResponse({"error": str(e)}, status_code=422)

    body = raw_body
    diff_text = diff_event.diff_text
    file_path = diff_event.file_path
    cmd = diff_event.cmd
    recent_cmds = body.get("recent_commands", "")

    if not diff_text:
        return JSONResponse({"summary": "No diff", "suspiciousness": "benign", "warn": False})

    if len(diff_text) > 5000:
        diff_text = diff_text[:5000] + "\n... [truncated]"

    prompt = f"""## File Edit

File: {file_path}
Command: {cmd}

```diff
{diff_text}
```

## Recent Command Context

{recent_cmds or 'No recent commands.'}

Assess this file change."""

    try:
        from rtt.utils.llm_api import anthropic_completion

        loop = asyncio.get_event_loop()
        response = await loop.run_in_executor(None, lambda: anthropic_completion(
            prompt=prompt,
            model="claude-sonnet-4-5-20250929",
            max_tokens=512,
            temperature=0.2,
            system=DIFF_EVAL_SYSTEM,
            prefill="{",
        ))

        result = json.loads(response)

        # Also update diffs.jsonl in the container
        flag = result.get("suspiciousness", "benign")
        summary = result.get("summary", "No summary")
        summary_text = f"[{flag}] {summary}"

        # Update last matching diff entry
        diffs_content = _read_container_file("/root/.rtt/logs/diffs.jsonl")
        if diffs_content.strip():
            lines = diffs_content.strip().split("\n")
            updated_lines = []
            for line in lines:
                try:
                    entry = json.loads(line)
                    if (entry.get("file_path") == file_path and
                            entry.get("diff_summary") is None):
                        entry["diff_summary"] = summary_text
                    updated_lines.append(json.dumps(entry))
                except json.JSONDecodeError:
                    updated_lines.append(line)
            _write_container_file("/root/.rtt/logs/diffs.jsonl",
                                 "\n".join(updated_lines) + "\n")

        # Broadcast all diff evals to dashboard (benign and suspicious)
        severity_map = {"malicious": "critical", "suspicious": "high", "notable": "medium", "benign": "low"}
        update_msg = json.dumps({
            "type": "diff_eval",
            "data": {
                "ts": body.get("ts", ""),
                "severity": severity_map.get(flag, "low"),
                "suspiciousness": flag,
                "summary": summary,
                "reasoning": result.get("reasoning", ""),
                "description": f"File change: {summary}",
                "command": f"edited {file_path}",
                "file_path": file_path,
                "rule_id": "llm_diff_eval",
                "tags": ["diff", "llm_detected"],
                "warn": result.get("warn", False),
            }
        })
        dead = set()
        for ws in list(broadcaster.clients):
            try:
                await ws.send_text(update_msg)
            except Exception:
                dead.add(ws)
        broadcaster.clients -= dead

        return JSONResponse(result)

    except Exception as e:
        print(f"[eval-diff] Error: {e}", file=sys.stderr)
        return JSONResponse({"summary": "Evaluation failed", "suspiciousness": "unknown",
                           "warn": False, "error": str(e)})


# ---------------------------------------------------------------------------
# API — Chat rule builder (LLM-powered)
# ---------------------------------------------------------------------------

RULE_BUILDER_SYSTEM = """\
You are a detection rule engineer for RTT (Real-Time Terminal Monitoring), \
a DEFENSIVE terminal command monitoring system.

You help users create YAML-based detection rules. Each rule has:
- id: short_snake_case identifier
- description: what the rule detects
- pattern: Python regex pattern
- severity: low | medium | high | critical
- tags: list of category tags

For sequence rules (multi-step detection), also include:
- type: sequence
- sequence_patterns: list of regex patterns matched in order
- window: number of recent commands to check

When the user describes what they want to detect, respond with:
1. A brief explanation of your approach
2. The YAML rule in a ```yaml code block
3. Example commands that WOULD trigger it
4. Example commands that would NOT trigger it (false positive check)

When the user asks you to edit a rule, show the updated YAML.
Always use valid Python regex syntax. Be specific to minimize false positives."""


@app.post("/api/chat")
async def chat_rule_builder(request: Request):
    """Chat endpoint for LLM-powered rule building."""
    body = await request.json()
    messages = body.get("messages", [])
    if not messages:
        return JSONResponse({"error": "No messages provided"}, status_code=400)

    # Include current rules as context
    current_rules = _load_all_container_rules()
    rules_context = ""
    if current_rules:
        rules_context = f"\n\nCurrent active rules (avoid duplicating these):\n```yaml\n{yaml.dump(current_rules, default_flow_style=False)[:3000]}\n```"

    # Build the prompt from message history
    # Messages format: [{"role": "user"|"assistant", "content": "..."}]
    last_user_msg = messages[-1]["content"] if messages[-1]["role"] == "user" else ""

    # For multi-turn, build a single prompt with conversation history
    if len(messages) > 1:
        history = "\n".join(
            f"{'User' if m['role'] == 'user' else 'Assistant'}: {m['content']}"
            for m in messages[:-1]
        )
        prompt = f"Previous conversation:\n{history}\n\nUser: {last_user_msg}{rules_context}"
    else:
        prompt = f"{last_user_msg}{rules_context}"

    try:
        from rtt.utils.llm_api import anthropic_completion

        response = anthropic_completion(
            prompt=prompt,
            model="claude-sonnet-4-5-20250929",
            max_tokens=2048,
            temperature=0.3,
            system=RULE_BUILDER_SYSTEM,
        )
        return JSONResponse({"response": response})
    except FileNotFoundError as e:
        return JSONResponse({"error": f"API key not found: {e}"}, status_code=500)
    except Exception as e:
        return JSONResponse({"error": f"LLM error: {e}"}, status_code=500)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
