# rtt-sink

## Purpose
Sink abstraction layer for RTT.  Provides a uniform interface (`SinkClient` Protocol)
for writing and reading RTT events (alerts, commands, diffs) regardless of whether
the backend is local JSONL files or a remote HTTP service.

## Adapters

### LocalFileSink
Reads and writes events as JSONL lines in the directory specified by `RttPaths.logs_dir`.

**fcntl.flock ownership invariant**

| File            | Writer         | Reader       |
|-----------------|----------------|--------------|
| alerts.jsonl    | Python (flock) | Python only  |
| commands.jsonl  | bash hook      | Python only  |
| diffs.jsonl     | bash hook      | Python only  |

`write_alert` acquires `fcntl.LOCK_EX` before appending and releases it in a
`finally` block, making it safe for multiple concurrent Python processes.
The bash hook appends to `commands.jsonl` and `diffs.jsonl` atomically (single
`echo … >>` redirect); Python never writes these files.

### HttpSink
Posts events to a remote endpoint via `httpx`.  Enabled by setting `RTT_SINK_URL`.

**HTTP retry policy**

| Attempt | Delay before retry |
|---------|--------------------|
| 1       | 0.1 s              |
| 2       | 0.2 s              |
| 3       | 0.4 s              |

After 3 failed attempts the event is silently dropped and the module-level
`SINK_HTTP_DROPS` counter is incremented.  4xx responses are NOT retried (they
indicate a client error that will not be fixed by retrying).

## Factory

```python
from rtt.sink import build_sink
from rtt.contracts import RttPaths

paths = RttPaths.from_env()
sink = build_sink(paths)  # HttpSink if RTT_SINK_URL set, else LocalFileSink
```

## Dependency tier
Tier 1 — depends on `rtt-contracts` only.  Must not import from any other RTT
sibling package.

## Environment variables

| Variable       | Default | Description                                      |
|----------------|---------|--------------------------------------------------|
| RTT_SINK_URL   | (none)  | If set, HttpSink is used; otherwise LocalFileSink |

(RTT_INGRESS is defined in rtt-contracts, not rtt-sink.)

## Error counters

- `rtt.sink.INVALID_ALERTS_REJECTED_ON_READ` — malformed JSONL lines skipped during read
- `rtt.sink.SINK_HTTP_DROPS` — events dropped after HTTP retry exhaustion
