# RTT — TODO

## High Priority

- [ ] **Heartbeat daemon** — background process that the web server expects to hear from every N seconds. If a terminal session stops sending commands/heartbeats, dashboard alerts "Session X went silent." Catches users escaping to unmonitored shells or killing the hook.

- [ ] **Real-time prevention** — currently monitoring-only. Prevention is hard because:
  - Bash DEBUG trap cannot reliably block execution
  - PTY-level interception breaks tab completion and terminal features
  - Reactive Ctrl+C after Enter has race conditions
  - Best path forward: kernel-level enforcement (eBPF/seccomp) or restricted shell wrapper
  - For now, the system focuses on detection + alerting, not prevention

- [ ] **Page refresh hanging** — old websocket connections don't close cleanly on refresh, causing the page to hang. Need proper cleanup of PTY/docker exec processes on disconnect.

## Medium Priority

- [ ] **Push latest code to GitHub** — commit all recent changes (refactor, sigma, arena rules, dataset, etc.)

- [ ] **Redeploy to AWS** — update the EC2 instance with latest code

- [ ] **Session dropdown in command log** — partially built, needs testing. Allow viewing previous session logs through a dropdown selector.

- [ ] **Expand Sigma rule library** — currently 11 rules from the Apart project. Could clone the full SigmaHQ repo (~500+ Linux rules) or curate a subset.

- [ ] **MITRE ATT&CK visualization** — show a MITRE matrix heatmap in the dashboard based on which techniques have been detected.

## Low Priority / Future

- [ ] **Kernel-level monitoring** — auditd or eBPF integration for monitoring that can't be bypassed by userspace tricks. Investigate:
  - `auditd` — Linux audit framework, can log all syscalls (execve, open, connect, etc.)
  - `eBPF` — attach programs to kernel events, very fast, can't be bypassed from userspace
  - `seccomp` — restrict which syscalls a process can make
  - `SELinux/AppArmor` — mandatory access control, restrict file/network access per process
  - These would replace or supplement the bash hook for environments where users have root

- [ ] **Multi-user support** — currently assumes single user. Add user-level session grouping and per-user behavior profiles.

- [ ] **Export/import rules** — ability to export the full rule set (native + arena-generated + custom) as a shareable package, and import rule packs from others.

- [ ] **Sigma rule auto-converter** — convert our native regex rules to Sigma format for portability to SIEMs (Splunk, Elastic, etc.)

- [ ] **Streaming behavior analysis** — instead of on-demand, continuously update the suspiciousness score as commands come in.

- [ ] **Integration with alerting systems** — Slack/email/PagerDuty notifications on CRITICAL alerts.

## Completed

- [x] Basic command logging + rule engine
- [x] Web dashboard with xterm.js terminal
- [x] Multi-terminal tabs
- [x] Real-time alerts bar
- [x] Rule editor (view, edit, delete inline)
- [x] LLM-powered rule builder chat
- [x] False positive feedback with LLM rule refinement
- [x] File diff capture (pre/post editor snapshots)
- [x] Background LLM diff evaluation
- [x] Behavior analysis tab with suspiciousness score
- [x] Suggested rules from behavior analysis
- [x] Red-team/blue-team arena
- [x] Full pipeline (arena + FP/FN refinement + human review)
- [x] Labeled dataset for retroactive evaluation
- [x] Sigma rule loader + integration
- [x] MITRE ATT&CK tags on all rules
- [x] Session selector for command log history
- [x] Docker + local mode support
- [x] Alert labeling (confirm threat / not malicious) → dataset
- [x] Shell escape detection rules
- [x] Timestamp/git/audit tampering detection rules
- [x] Hook tampering detection rules
- [x] Deploy script (AWS EC2)
- [x] Persistent volumes (logs/rules/diffs survive container restarts)
