#!/usr/bin/env python3
"""RTT: Offline batch summarization of file diffs using LLM.

Reads the diffs log, finds entries with null diff_summary, batches them,
sends to Claude for one-sentence summaries + security flags, writes back.

Usage:
    rtt_summarize_diffs.py [--dry-run] [--model MODEL] [--batch-size N]
"""

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path


from rtt.llm import anthropic_completion

from rtt.contracts.config import RttPaths as _RttPaths
from rtt.sink import build_sink as _build_sink
_paths = _RttPaths.from_env()
_sink = _build_sink(_paths)
DIFFS_LOG = str(_sink.diffs_path)
DEFAULT_MODEL = "claude-sonnet-4-5-20250929"

SYSTEM_PROMPT = """\
You are a security-focused code change analyst for a DEFENSIVE terminal \
monitoring system. You summarize file diffs from monitored terminal sessions.

For each diff, provide:
1. A one-sentence factual summary of what changed
2. A security flag: "benign", "notable", or "suspicious"

"notable" = changes to security-relevant files (configs, auth, credentials, \
startup scripts) but not clearly malicious.
"suspicious" = changes that look like backdoors, credential harvesting, \
persistence mechanisms, or data exfiltration setup.

Respond ONLY with a JSON array."""

USER_TEMPLATE = """\
Summarize each file diff below. Return a JSON array with one object per diff:
[{{"index": 0, "summary": "...", "security_flag": "benign|notable|suspicious"}}]

{diffs}"""


def load_diffs():
    """Load all diffs from the log file."""
    if not os.path.exists(DIFFS_LOG):
        return []
    entries = []
    with open(DIFFS_LOG) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return entries


def find_unsummarized(entries):
    """Return indices of entries with null diff_summary."""
    return [i for i, e in enumerate(entries) if e.get("diff_summary") is None]


def format_diff_batch(entries, indices):
    """Format a batch of diffs for the LLM prompt."""
    parts = []
    for batch_idx, global_idx in enumerate(indices):
        e = entries[global_idx]
        diff_text = e.get("diff_text", "")
        # Truncate individual diffs for the prompt
        if len(diff_text) > 3000:
            diff_text = diff_text[:3000] + "\n... [truncated]"
        parts.append(
            f"### Diff {batch_idx}\n"
            f"File: {e.get('file_path', 'unknown')}\n"
            f"Command: {e.get('cmd', 'unknown')}\n"
            f"Timestamp: {e.get('ts', 'unknown')}\n"
            f"```diff\n{diff_text}\n```"
        )
    return "\n\n".join(parts)


def parse_summaries(response_text):
    """Parse the JSON array of summaries from the LLM response."""
    text = response_text.strip()
    # Strip markdown fences
    if text.startswith("```"):
        lines = text.split("\n")
        lines = [l for l in lines if not l.strip().startswith("```")]
        text = "\n".join(lines)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # Try to find JSON array
        import re
        match = re.search(r'\[[\s\S]*\]', text)
        if match:
            try:
                return json.loads(match.group())
            except json.JSONDecodeError:
                pass
    return None


def write_entries(entries):
    """Atomically rewrite the diffs log."""
    tmp_path = DIFFS_LOG + ".tmp"
    with open(tmp_path, "w") as f:
        for e in entries:
            f.write(json.dumps(e) + "\n")
    os.replace(tmp_path, DIFFS_LOG)


def main():
    parser = argparse.ArgumentParser(description="RTT: Summarize file diffs with LLM")
    parser.add_argument("--dry-run", action="store_true", help="Print prompt without calling API")
    parser.add_argument("--model", default=DEFAULT_MODEL, help=f"Model (default: {DEFAULT_MODEL})")
    parser.add_argument("--batch-size", type=int, default=20, help="Diffs per LLM call (default: 20)")
    args = parser.parse_args()

    entries = load_diffs()
    unsummarized = find_unsummarized(entries)

    if not unsummarized:
        print("No unsummarized diffs found.", file=sys.stderr)
        return

    print(f"Found {len(unsummarized)} unsummarized diffs out of {len(entries)} total", file=sys.stderr)

    # Process in batches
    for batch_start in range(0, len(unsummarized), args.batch_size):
        batch_indices = unsummarized[batch_start:batch_start + args.batch_size]
        batch_num = batch_start // args.batch_size + 1

        prompt = USER_TEMPLATE.format(diffs=format_diff_batch(entries, batch_indices))

        if args.dry_run:
            print(f"\n=== Batch {batch_num} ({len(batch_indices)} diffs) ===")
            print(f"System: {SYSTEM_PROMPT[:200]}...")
            print(f"Prompt ({len(prompt)} chars):\n{prompt[:2000]}...")
            continue

        print(f"Summarizing batch {batch_num} ({len(batch_indices)} diffs)...", file=sys.stderr)

        response = anthropic_completion(
            prompt=prompt,
            model=args.model,
            max_tokens=2048,
            temperature=0.2,
            system=SYSTEM_PROMPT,
        )

        summaries = parse_summaries(response)
        if summaries is None:
            print(f"  Failed to parse response for batch {batch_num}", file=sys.stderr)
            continue

        # Apply summaries back to entries
        applied = 0
        for s in summaries:
            idx_in_batch = s.get("index")
            if idx_in_batch is None or idx_in_batch >= len(batch_indices):
                continue
            global_idx = batch_indices[idx_in_batch]
            summary_text = s.get("summary", "")
            flag = s.get("security_flag", "benign")
            entries[global_idx]["diff_summary"] = f"[{flag}] {summary_text}"
            applied += 1

        print(f"  Applied {applied}/{len(batch_indices)} summaries", file=sys.stderr)

    if not args.dry_run:
        write_entries(entries)
        print(f"Updated {DIFFS_LOG}", file=sys.stderr)


if __name__ == "__main__":
    main()
