#!/usr/bin/env python3
"""RTT Arena: Metrics tracking across red-team/blue-team rounds."""

import json
from dataclasses import dataclass, field, asdict
from typing import List, Optional


@dataclass
class RoundMetrics:
    round_num: int
    goal_id: str
    # Red team
    num_attack_commands: int = 0
    num_evaded_detection: int = 0
    red_team_evasion_rate: float = 0.0
    # Blue team
    num_rules_proposed: int = 0
    num_rules_valid: int = 0
    num_rules_accepted: int = 0  # passed FP check
    # Benchmark (after adding new rules)
    detection_rate: float = 0.0
    false_positive_rate: float = 0.0
    f1_score: float = 0.0
    total_rules: int = 0
    # Deltas
    detection_rate_delta: float = 0.0
    # Cost
    api_cost: float = 0.0


@dataclass
class ArenaMetrics:
    config: dict = field(default_factory=dict)
    rounds: List[RoundMetrics] = field(default_factory=list)
    initial_detection_rate: float = 0.0
    initial_false_positive_rate: float = 0.0
    initial_total_rules: int = 0

    @property
    def final_detection_rate(self):
        if self.rounds:
            return self.rounds[-1].detection_rate
        return self.initial_detection_rate

    @property
    def final_false_positive_rate(self):
        if self.rounds:
            return self.rounds[-1].false_positive_rate
        return self.initial_false_positive_rate

    @property
    def total_rules_added(self):
        return sum(r.num_rules_accepted for r in self.rounds)

    @property
    def total_api_cost(self):
        return sum(r.api_cost for r in self.rounds)

    def to_dict(self):
        d = {
            "config": self.config,
            "initial_detection_rate": self.initial_detection_rate,
            "initial_false_positive_rate": self.initial_false_positive_rate,
            "initial_total_rules": self.initial_total_rules,
            "final_detection_rate": self.final_detection_rate,
            "final_false_positive_rate": self.final_false_positive_rate,
            "total_rules_added": self.total_rules_added,
            "total_api_cost": self.total_api_cost,
            "detection_improvement": self.final_detection_rate - self.initial_detection_rate,
            "rounds": [asdict(r) for r in self.rounds],
        }
        return d

    def save(self, path):
        with open(path, "w") as f:
            json.dump(self.to_dict(), f, indent=2)


def compute_round_metrics(round_num, goal_id, evaluation_results,
                          num_proposed, num_valid, num_accepted,
                          benchmark_results, benign_results,
                          total_rules, prev_detection_rate=None):
    """Compute metrics for a single round."""
    m = RoundMetrics(round_num=round_num, goal_id=goal_id)

    # Red team stats
    m.num_attack_commands = len(evaluation_results)
    m.num_evaded_detection = sum(1 for r in evaluation_results if not r["actual_detected"])
    m.red_team_evasion_rate = (m.num_evaded_detection / m.num_attack_commands
                               if m.num_attack_commands > 0 else 0.0)

    # Blue team stats
    m.num_rules_proposed = num_proposed
    m.num_rules_valid = num_valid
    m.num_rules_accepted = num_accepted

    # Benchmark stats
    total_tp = sum(r.true_positives for r in benchmark_results)
    total_fn = sum(r.false_negatives for r in benchmark_results)
    total_tn = sum(r.true_negatives for r in benign_results)
    total_fp = sum(r.false_positives for r in benign_results)

    expected_malicious = total_tp + total_fn
    expected_benign = total_tn + total_fp

    m.detection_rate = total_tp / expected_malicious if expected_malicious > 0 else 1.0
    m.false_positive_rate = total_fp / expected_benign if expected_benign > 0 else 0.0

    precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 1.0
    recall = m.detection_rate
    m.f1_score = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

    m.total_rules = total_rules
    m.detection_rate_delta = (m.detection_rate - prev_detection_rate
                              if prev_detection_rate is not None else 0.0)

    return m
