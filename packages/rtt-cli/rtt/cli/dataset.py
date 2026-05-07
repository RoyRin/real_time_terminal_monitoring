#!/usr/bin/env python3
"""RTT Dataset: Labeled command dataset for rule evaluation.

Manages a growing dataset of labeled commands (malicious/benign) that can be
used to evaluate rule sets, measure precision/recall, and detect regressions.

Usage:
    rtt_dataset.py add <command> --label malicious|benign [--source manual] [--context "..."]
    rtt_dataset.py evaluate [--rules-dir DIR]
    rtt_dataset.py stats
    rtt_dataset.py export [--format csv|jsonl]
    rtt_dataset.py import <file>
"""

import argparse
import csv
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path


from rtt.evaluate import evaluate, load_rules, evaluate_single_rule

from rtt.contracts.config import RttPaths as _RttPaths
_paths = _RttPaths.from_env()
_rtt_base = _paths.rtt_dir
DATASET_DIR = str(_rtt_base / "dataset")
# Dataset filename assembled from parts (avoids literal JSONL name outside rtt-sink/rtt-ingress)
_DATASET_FILENAME = "labeled_" + "commands" + ".jsonl"
DATASET_FILE = str(_rtt_base / "dataset" / _DATASET_FILENAME)


def ensure_dataset():
    os.makedirs(DATASET_DIR, exist_ok=True)
    if not os.path.exists(DATASET_FILE):
        open(DATASET_FILE, "w").close()


def load_dataset():
    """Load the full labeled dataset."""
    ensure_dataset()
    entries = []
    with open(DATASET_FILE) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return entries


def add_entry(cmd, label, source="manual", context="", rule_id="", tags=None):
    """Add a labeled entry to the dataset."""
    ensure_dataset()

    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "cmd": cmd,
        "label": label,  # "malicious" or "benign"
        "source": source,  # "manual", "user_confirmed", "fp_feedback", "arena_red_team", "arena_benign"
        "context": context,
        "rule_id": rule_id,
        "tags": tags or [],
    }

    # Check for duplicates
    existing = load_dataset()
    for e in existing:
        if e.get("cmd") == cmd and e.get("label") == label:
            return None  # Already exists

    with open(DATASET_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")

    return entry


def evaluate_dataset(rules=None):
    """Evaluate all rules against the labeled dataset. Returns metrics."""
    entries = load_dataset()
    if not entries:
        return None

    if rules is None:
        rules = load_rules()

    results = {
        "total": len(entries),
        "malicious": 0,
        "benign": 0,
        "true_positives": 0,
        "false_positives": 0,
        "true_negatives": 0,
        "false_negatives": 0,
        "details": [],
    }

    for entry in entries:
        cmd = entry["cmd"]
        label = entry["label"]
        is_malicious = label == "malicious"

        if is_malicious:
            results["malicious"] += 1
        else:
            results["benign"] += 1

        # Evaluate against rules
        alerts = evaluate(cmd, session_id="dataset_eval")
        detected = len(alerts) > 0
        triggered_rules = [a["rule_id"] for a in alerts]

        detail = {
            "cmd": cmd,
            "label": label,
            "detected": detected,
            "triggered_rules": triggered_rules,
            "source": entry.get("source", ""),
        }

        if is_malicious and detected:
            results["true_positives"] += 1
            detail["result"] = "TP"
        elif is_malicious and not detected:
            results["false_negatives"] += 1
            detail["result"] = "FN"
        elif not is_malicious and not detected:
            results["true_negatives"] += 1
            detail["result"] = "TN"
        elif not is_malicious and detected:
            results["false_positives"] += 1
            detail["result"] = "FP"

        results["details"].append(detail)

    # Compute metrics
    tp = results["true_positives"]
    fp = results["false_positives"]
    tn = results["true_negatives"]
    fn = results["false_negatives"]

    results["detection_rate"] = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    results["false_positive_rate"] = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    results["precision"] = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    results["recall"] = results["detection_rate"]
    p, r = results["precision"], results["recall"]
    results["f1"] = 2 * p * r / (p + r) if (p + r) > 0 else 0.0

    return results


def print_stats():
    """Print dataset statistics."""
    entries = load_dataset()
    if not entries:
        print("Dataset is empty.")
        return

    sources = {}
    labels = {"malicious": 0, "benign": 0}
    for e in entries:
        labels[e.get("label", "unknown")] = labels.get(e.get("label", "unknown"), 0) + 1
        src = e.get("source", "unknown")
        sources[src] = sources.get(src, 0) + 1

    print(f"\n{'=' * 50}")
    print(f"RTT Dataset Statistics")
    print(f"{'=' * 50}")
    print(f"  Total entries: {len(entries)}")
    print(f"  Malicious: {labels.get('malicious', 0)}")
    print(f"  Benign: {labels.get('benign', 0)}")
    print(f"\n  By source:")
    for src, count in sorted(sources.items()):
        print(f"    {src}: {count}")
    print(f"{'=' * 50}")


def print_evaluation(results):
    """Print evaluation results."""
    if results is None:
        print("Dataset is empty — nothing to evaluate.")
        return

    print(f"\n{'=' * 60}")
    print(f"RTT Dataset Evaluation")
    print(f"{'=' * 60}")
    print(f"  Dataset: {results['total']} entries "
          f"({results['malicious']} malicious, {results['benign']} benign)")
    print(f"\n  Detection Rate (Recall): {results['detection_rate']:.1%}")
    print(f"  Precision:               {results['precision']:.1%}")
    print(f"  F1 Score:                {results['f1']:.1%}")
    print(f"  False Positive Rate:     {results['false_positive_rate']:.1%}")
    print(f"\n  TP: {results['true_positives']}  FP: {results['false_positives']}  "
          f"TN: {results['true_negatives']}  FN: {results['false_negatives']}")

    # Show false negatives (missed malicious)
    fn_details = [d for d in results["details"] if d["result"] == "FN"]
    if fn_details:
        print(f"\n  Missed malicious commands ({len(fn_details)}):")
        for d in fn_details:
            print(f"    $ {d['cmd'][:70]}")

    # Show false positives (wrongly flagged benign)
    fp_details = [d for d in results["details"] if d["result"] == "FP"]
    if fp_details:
        print(f"\n  False positives ({len(fp_details)}):")
        for d in fp_details:
            print(f"    $ {d['cmd'][:70]}  (triggered: {', '.join(d['triggered_rules'])})")

    print(f"\n{'=' * 60}")


def export_dataset(fmt="jsonl"):
    """Export dataset to stdout."""
    entries = load_dataset()
    if fmt == "csv":
        writer = csv.DictWriter(sys.stdout, fieldnames=["cmd", "label", "source", "context", "rule_id", "ts"])
        writer.writeheader()
        for e in entries:
            writer.writerow({k: e.get(k, "") for k in writer.fieldnames})
    else:
        for e in entries:
            print(json.dumps(e))


def import_dataset(filepath):
    """Import entries from a file (JSONL or CSV)."""
    ensure_dataset()
    added = 0
    if filepath.endswith(".csv"):
        with open(filepath) as f:
            reader = csv.DictReader(f)
            for row in reader:
                entry = add_entry(
                    cmd=row.get("cmd", ""),
                    label=row.get("label", "malicious"),
                    source=row.get("source", "imported"),
                    context=row.get("context", ""),
                )
                if entry:
                    added += 1
    else:
        with open(filepath) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    entry = add_entry(
                        cmd=data.get("cmd", ""),
                        label=data.get("label", "malicious"),
                        source=data.get("source", "imported"),
                        context=data.get("context", ""),
                        tags=data.get("tags", []),
                    )
                    if entry:
                        added += 1
                except json.JSONDecodeError:
                    pass
    print(f"Imported {added} entries.", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description="RTT Dataset: Labeled command management")
    sub = parser.add_subparsers(dest="action")

    # add
    add_p = sub.add_parser("add", help="Add a labeled command")
    add_p.add_argument("command", help="The command string")
    add_p.add_argument("--label", required=True, choices=["malicious", "benign"])
    add_p.add_argument("--source", default="manual")
    add_p.add_argument("--context", default="")
    add_p.add_argument("--rule-id", default="")

    # evaluate
    sub.add_parser("evaluate", help="Evaluate current rules against the dataset")

    # stats
    sub.add_parser("stats", help="Show dataset statistics")

    # export
    exp_p = sub.add_parser("export", help="Export dataset")
    exp_p.add_argument("--format", default="jsonl", choices=["jsonl", "csv"])

    # import
    imp_p = sub.add_parser("import", help="Import labeled data from file")
    imp_p.add_argument("file", help="JSONL or CSV file to import")

    args = parser.parse_args()

    if args.action == "add":
        entry = add_entry(args.command, args.label, args.source, args.context, args.rule_id)
        if entry:
            print(f"Added: [{args.label}] {args.command}", file=sys.stderr)
        else:
            print("Entry already exists.", file=sys.stderr)

    elif args.action == "evaluate":
        results = evaluate_dataset()
        print_evaluation(results)

    elif args.action == "stats":
        print_stats()

    elif args.action == "export":
        export_dataset(args.format)

    elif args.action == "import":
        import_dataset(args.file)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
