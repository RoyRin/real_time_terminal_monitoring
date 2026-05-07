# Goal: RTT — Monorepo Restructure (PR-A of two)

## Intent

Mechanical restructure of the repo to a `packages/` + `services/` monorepo using `uv` workspaces and PEP 420 namespace packages. **No new adapters, no new behavior** — just move physical files and wire the workspace. Imports stay `rtt.contracts.*`, `rtt.core.*`, `rtt.sigma`, `rtt.evaluate` etc.

This is **PR-A of two**. PR-B (`workspace/goal-rtt-adapters-v2.md`) lands the Sink/Ingress/LLM adapters on top of this layout. Splitting them keeps each PR mechanical and bisectable.

See workspace/goal-rtt-restructure.md for full success criteria (12 criteria).
