#!/usr/bin/env python3
"""RTT BPF sandbox pipeline: starts the BPF agent, evaluates events, writes alerts.

Usage: python3 sandbox-pipeline.py
Environment:
  RTT_BPF_AGENT_PATH: path to rtt-bpf-agent binary (default: /opt/rtt/rtt-bpf-agent)
  RTT_DIR: RTT data dir (default: /var/lib/rtt)
  RTT_RULES_DIR: rules dir (default: RTT_DIR/rules)
  RTT_SIGMA_DIR: sigma rules dir (default: RTT_DIR/sigma_rules)
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from datetime import datetime
import uuid

# Configuration
AGENT_PATH = os.environ.get("RTT_BPF_AGENT_PATH", "/opt/rtt/rtt-bpf-agent")
RTT_DIR = Path(os.environ.get("RTT_DIR", "/var/lib/rtt"))
RULES_DIR = Path(os.environ.get("RTT_RULES_DIR", str(RTT_DIR / "rules")))
SIGMA_DIR = Path(os.environ.get("RTT_SIGMA_DIR", str(RTT_DIR / "sigma_rules")))
ALERTS_FILE = Path("/var/log/rtt-alerts.jsonl")

import re
import yaml  # pip install pyyaml

def load_native_rules():
    rules = []
    for f in RULES_DIR.glob("*.yaml"):
        with open(f) as fp:
            data = yaml.safe_load(fp)
        if isinstance(data, list):
            rules.extend(data)
        elif isinstance(data, dict):
            rules.append(data)
    return rules

def match_native_rule(rule, cmd, history):
    if rule.get("type") == "sequence":
        patterns = rule.get("sequence_patterns", [])
        window = rule.get("window", 10)
        recent = list(history[-window:]) + [cmd]
        idx = 0
        for c in recent:
            try:
                if re.search(patterns[idx], c):
                    idx += 1
                    if idx >= len(patterns):
                        return True
            except:
                pass
        return False
    else:
        pattern = rule.get("pattern", "")
        if not pattern:
            return False
        try:
            if not re.search(pattern, cmd):
                return False
            for excl in rule.get("exclude_patterns", []):
                if re.search(excl, cmd):
                    return False
            return True
        except:
            return False

def evaluate(cmd, session_id, native_rules, history):
    alerts = []
    ts = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"
    for rule in native_rules:
        if match_native_rule(rule, cmd, history):
            severity_map = {"low": "low", "medium": "medium", "high": "high", "critical": "critical"}
            alert = {
                "schema_version": 1,
                "ts": ts,
                "rule_id": rule.get("id", "unknown"),
                "rule_source": "native",
                "description": rule.get("description", ""),
                "severity": severity_map.get(rule.get("severity", "medium"), "medium"),
                "tags": rule.get("tags", []),
                "mitre": rule.get("mitre", []),
                "command": cmd,
                "session_id": session_id,
                "sigma_level": None,
                "falsepositives": [],
            }
            alerts.append(alert)
    return alerts

def main():
    # Ensure alerts file exists
    ALERTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    ALERTS_FILE.touch()

    native_rules = load_native_rules()
    print(f"Loaded {len(native_rules)} native rules", flush=True)

    proc = subprocess.Popen([AGENT_PATH], stdout=subprocess.PIPE, stderr=sys.stderr, text=True)
    print(f"rtt-bpf-agent started (pid {proc.pid})", flush=True)

    history = []
    session_id = f"bpf-pipeline-{proc.pid}"

    for line in proc.stdout:
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
            cmd = event.get("cmd", "")
            if not cmd:
                continue
            history.append(cmd)
            if len(history) > 100:
                history = history[-100:]

            alerts = evaluate(cmd, event.get("session_id", session_id), native_rules, history)
            for alert in alerts:
                with open(ALERTS_FILE, "a") as f:
                    f.write(json.dumps(alert) + "\n")
                print(f"ALERT: {alert['rule_id']} for: {cmd}", flush=True)
        except Exception as e:
            print(f"Error processing event: {e}", flush=True)

    print("Agent exited", flush=True)

if __name__ == "__main__":
    main()
