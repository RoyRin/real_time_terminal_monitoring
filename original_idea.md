Project 1: Real-time Terminal Command Analysis & Alerting
Summary

Develop an LLM-based system for analyzing terminal sessions in real-time to detect potentially malicious or risky commands from insiders (both intentional and accidental). The system would sit on a tunnel between developer workstations and cloud-hosted development environments, with minimal local footprint—just data collection, with analysis happening centrally. The research focus is on using LLMs to detect threats that rule-based systems miss: context-dependent risks, subtle exfiltration attempts, or commands that are individually benign but suspicious in sequence.

Ideal Fellow Background

Software engineering with some security experience. Familiarity with terminal/shell environments and log analysis. Bonus: experience with LLMs for classification or anomaly detection tasks.

Milestones

Build or curate a dataset of benign terminal sessions (potentially from public sources or synthetic generation), then create a framework for injecting realistic malicious patterns
Develop and evaluate LLM-based detection approaches, benchmarking against simple baselines (regex, heuristics)
Prototype a working system that can analyze SSH sessions with reasonable latency (minutes) and demonstrate detection of injected threats
Write up findings, including analysis of false positive rates and comparison to traditional approaches
