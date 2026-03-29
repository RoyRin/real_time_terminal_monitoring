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

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

app = FastAPI(title="RTT Web Dashboard")

CONTAINER_NAME = "rtt-sandbox"
STATIC_DIR = Path(__file__).parent / "static"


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

    async def stop(self):
        for t in self._tasks:
            t.cancel()

    async def _tail(self, file_type: str):
        path = f"/root/.rtt/logs/{file_type}.jsonl"
        event_type = "alert" if file_type == "alerts" else "command"

        while True:
            try:
                proc = await asyncio.create_subprocess_exec(
                    "docker", "exec", CONTAINER_NAME,
                    "tail", "-n", "50", "-f", path,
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


broadcaster = EventBroadcaster()


# ---------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------

@app.on_event("startup")
async def startup():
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

    # Use `script` to wrap docker exec — this forces PTY allocation.
    # macOS: script -q /dev/null <cmd>
    # Linux: script -qc <cmd> /dev/null
    import platform
    if platform.system() == "Darwin":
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

    # Get initial size from client (if sent quickly), default 24x80
    master_fd, proc = await loop.run_in_executor(None, _open_docker_shell)

    async def read_pty():
        """Read from PTY master, send to websocket as binary."""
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
        """Read from websocket, write to PTY master."""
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
# API — rules listing
# ---------------------------------------------------------------------------

@app.get("/api/rules")
async def get_rules():
    result = subprocess.run(
        ["docker", "exec", CONTAINER_NAME, "cat", "/root/.rtt/rules/default_rules.yaml"],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        return JSONResponse({"error": "Could not read rules"}, status_code=500)
    try:
        import yaml
        rules = yaml.safe_load(result.stdout)
        return JSONResponse({"rules": rules, "count": len(rules)})
    except Exception:
        return JSONResponse({"raw": result.stdout})


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
