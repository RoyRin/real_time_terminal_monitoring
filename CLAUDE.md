# Real-Time Terminal Monitoring (RTT)

RTT hooks into bash to detect malicious commands and file edits in real time.

## Architecture

### Dependency tiers

```
Tier 0   rtt-contracts   Pydantic models + RttPaths (no sibling deps)
           |    \    \         \
Tier 1  rtt-core  rtt-llm  rtt-sink  rtt-ingress
        Evaluator  LLM API  Storage  Event stream
           |    \       |        |
Tier 1b                      rtt-bpf-agent   eBPF ring-buffer binary (Rust/aya)
           |    \       |                    spawned as subprocess by BpfRingbufIngress
Tier 2  rtt-diff  rtt-arena    Diff analysis + adversarial loop
              \      /
Tier 3       rtt-cli            9 console scripts (composition root: rtt.core.runtime)
                |
Tier 4  services/rtt-dashboard  Browser UI + websocket terminal
```

### Workspace layout

```
packages/
  rtt-contracts/   # CLAUDE.md — models + paths (RttPaths)
  rtt-core/        # CLAUDE.md — evaluator + sigma + I/O shim + runtime.py (composition root)
  rtt-cli/         # CLAUDE.md — 9 console scripts
  rtt-arena/       # CLAUDE.md — adversarial loop
  rtt-diff/        # CLAUDE.md — diff evaluator
  rtt-sink/        # CLAUDE.md — LocalFileSink + HttpSink, SinkClient Protocol
  rtt-ingress/     # CLAUDE.md — BashHookIngress + BpfRingbufIngress, IngressClient Protocol
  rtt-llm/         # CLAUDE.md — LLM API wrappers (anthropic, openai, openrouter) + cost tracker
  rtt-bpf-agent/   # CLAUDE.md — eBPF ring-buffer agent (Rust/aya); spawned by BpfRingbufIngress
services/
  rtt-dashboard/   # CLAUDE.md — FastAPI + xterm.js dashboard
```

### Adapter selection (PR-B)

Runtime adapters are selected via environment variables and wired in a single
composition root at `rtt.core.runtime.build_runtime(paths)`:

| Env var         | Default  | Effect                                                       |
|-----------------|----------|--------------------------------------------------------------|
| `RTT_SINK_URL`  | unset    | unset → `LocalFileSink`; set → `HttpSink(url)`               |
| `RTT_INGRESS`   | `bash`   | `bash` → `BashHookIngress`; `bpf` → `BpfRingbufIngress`        |

### Path convention
All runtime paths go through `RttPaths.from_env()` (defined in rtt-contracts). Never define `RTT_DIR =`, `RULES_DIR =`, or `LOGS_DIR =` outside `rtt/contracts/`.

### Running tests
```
python3 -m pytest -q
```
