# Real-Time Terminal Monitoring (RTT)

RTT hooks into bash to detect malicious commands and file edits in real time.

## Architecture

### Dependency tiers

```
Tier 0   rtt-contracts   Pydantic models + RttPaths (no sibling deps)
           |         \
Tier 1  rtt-core   rtt-utils   Evaluator + LLM client (no cross-dep)
           |    \       |
Tier 2  rtt-diff  rtt-arena    Diff analysis + adversarial loop
              \      /
Tier 3       rtt-cli            9 console scripts
                |
Tier 4  services/rtt-dashboard  Browser UI + websocket terminal
```

### Workspace layout

```
packages/
  rtt-contracts/   # CLAUDE.md — models + paths
  rtt-core/        # CLAUDE.md — evaluator + sigma + I/O shim
  rtt-cli/         # CLAUDE.md — 9 console scripts
  rtt-arena/       # CLAUDE.md — adversarial loop
  rtt-diff/        # CLAUDE.md — diff evaluator
  rtt-utils/       # CLAUDE.md — LLM API wrappers + cost tracker
services/
  rtt-dashboard/   # CLAUDE.md — Flask + xterm.js dashboard
```

### Path convention
All runtime paths go through `RttPaths.from_env()` (defined in rtt-contracts). Never define `RTT_DIR =`, `RULES_DIR =`, or `LOGS_DIR =` outside `rtt/contracts/`.

### Running tests
```
python3 -m pytest -q
```
