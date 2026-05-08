# rtt-ingress

## Purpose
Tier 1 package providing the IngressClient protocol and implementations for reading RTT events from the bash hook's JSONL files.

## Adapters

### BashHookIngress (default)
- Reads `commands.jsonl` and `diffs.jsonl` produced by `hooks/rtt_hook.sh`
- Lines from `commands.jsonl` are validated as `CommandEvent`
- Lines from `diffs.jsonl` are validated as `DiffEvent`
- Malformed lines (bad JSON or schema violations) are skipped; `INVALID_INGRESS_EVENTS_REJECTED` counter incremented
- Selected when `RTT_INGRESS=bash` (default)

### BpfRingbufIngress
- Real implementation using the `rtt-bpf-agent` eBPF binary
- Selected when `RTT_INGRESS=bpf`
- **How it works:**
  1. Starts `rtt-bpf-agent` as a subprocess
  2. Reads newline-delimited JSON from the agent's stdout
  3. Validates each line as a `CommandEvent` (schema version 2)
  4. Yields validated events to the evaluator pipeline
- **Agent path resolution** (first match wins):
  1. Explicit path passed as constructor argument
  2. `RTT_BPF_AGENT_PATH` environment variable
  3. `/opt/rtt/rtt-bpf-agent` (default install location)
- **Deployment model:**
  - Requires Linux kernel ≥ 6.x (for full BTF + ring-buffer support)
  - Requires `CAP_BPF` + `CAP_PERFMON`, or run as root
  - Intended to run as a root daemon (e.g., via systemd unit `rtt-bpf-agent.service`)
  - The rtt-bpf-agent binary is built from `packages/rtt-bpf-agent/` (Rust + aya)

## Contract with hooks/rtt_hook.sh
`hooks/rtt_hook.sh` is the bash-side producer that writes to `commands.jsonl` and `diffs.jsonl`. The ingress reads (never writes) these files. `LocalFileSink` also reads these files via `read_commands()`/`read_diffs()`.

## Factory
`build_ingress(paths: RttPaths) -> IngressClient` reads `paths.ingress_kind` (from `RTT_INGRESS` env, default `"bash"`) to select the adapter. The selection is determined at `RttPaths` construction time — no free-floating env reads in the factory.

## Adding a new adapter
1. Implement `IngressClient` Protocol
2. Add to `build_ingress()` factory
3. Update `RttPaths.ingress_kind` Literal if a new env value is needed
4. Document here
