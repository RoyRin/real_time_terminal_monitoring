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

### BpfRingbufIngress (stub)
- STUB ONLY — raises `NotImplementedError` when `stream_events()` is iterated
- Placeholder for the future BPF ring-buffer agent
- Selected when `RTT_INGRESS=bpf`
- Full implementation tracked in `workspace/goal-rtt-bpf-agent.md`

## Contract with hooks/rtt_hook.sh
`hooks/rtt_hook.sh` is the bash-side producer that writes to `commands.jsonl` and `diffs.jsonl`. The ingress reads (never writes) these files. `LocalFileSink` also reads these files via `read_commands()`/`read_diffs()`.

## Factory
`build_ingress(paths: RttPaths) -> IngressClient` reads `paths.ingress_kind` (from `RTT_INGRESS` env, default `"bash"`) to select the adapter. The selection is determined at `RttPaths` construction time — no free-floating env reads in the factory.

## Adding a new adapter
1. Implement `IngressClient` Protocol
2. Add to `build_ingress()` factory
3. Update `RttPaths.ingress_kind` Literal if a new env value is needed
4. Document here
