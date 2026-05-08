# rtt-bpf-agent

Kernel-level BPF agent capturing `execve` and `execveat` syscalls.

## Why aya

aya was chosen for verifier-friendliness, Rust memory safety, and single-binary embedding via `aya-build`/`include_bytes!`. The BPF object is compiled and embedded at build time, producing a single `rtt-bpf-agent` binary with no runtime `.o` dependency.

## Observe-only (not BPF-LSM)

This agent observes syscalls and emits events to userspace. It does NOT block execution. BPF-LSM blocking is a separate future PR. The kernel BPF verifier guarantees the program cannot crash the host.

## Deployment model

- Runs as root daemon (or with `CAP_BPF` + `CAP_PERFMON`)
- Writes `CommandEvent` JSON lines to stdout
- Consumes ring buffer from kernel BPF program
- Linux ≥6.x with BTF required

## Threat model addressed

Raises the attack floor from "any user can bypass bash hook" to "root + audited BPF detach". The BPF program captures exec syscalls at kernel level, bypassing shell-level hooks.

## Threat model NOT addressed

A root attacker can kill the userspace consumer. Off-host signed sink (PR-D) closes that gap.

## Reaper schedule

`tools/reap-stale-bpf-sandboxes.sh` MUST run nightly and before each new dispatch to garbage-collect any leaked test VMs. Run via cron or as a pre-dispatch hook.
