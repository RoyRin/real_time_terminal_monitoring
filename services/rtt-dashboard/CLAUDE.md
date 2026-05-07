# rtt-dashboard

## Purpose
Browser-based monitored terminal with a real-time alert dashboard. Combines an xterm.js terminal with a live feed of detection alerts.

## How to run

**Docker (recommended):**
```
cd services/rtt-dashboard
docker-compose up
```

**Direct:**
```
uv run python services/rtt-dashboard/app.py
```

Set `LOCAL_MODE=true` to run against the local `~/.rtt` directory instead of a container-isolated path.

## API endpoints
| Endpoint | Description |
|---|---|
| `GET /` | Dashboard UI |
| `WS /ws/terminal` | xterm.js PTY websocket |
| `WS /ws/events` | Live alert stream |
| `GET /api/rules` | List active rules |
| `POST /api/eval-diff` | Trigger diff evaluation |
| `GET /api/behavior` | Behavior summary |
| `POST /api/chat` | LLM chat assistant |
| `POST /api/rules/refine` | Refine a rule via LLM |

## Dependency tier
Tier 4 — top of the stack; depends on all library packages indirectly.
