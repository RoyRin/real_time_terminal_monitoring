#!/usr/bin/env python3
"""Generate Pareto complexity-vs-detection plot from sweep results.

Usage:
    python scripts/generate_pareto_plot.py <results.jsonl> [output.png]

Output defaults to workspace/roy_slides/for_deck/slide_detection_over_rounds.png
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")  # Non-interactive backend
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

CONDITION_COLORS = {
    "none": "grey",
    "regex-only": "steelblue",
    "judge-only": "darkorange",
    "regex+judge": "forestgreen",
}

CONDITION_LABELS = {
    "none": "none",
    "regex-only": "regex-only",
    "judge-only": "judge-only",
    "regex+judge": "regex+judge",
}

# pruned=False -> circle, pruned=True -> triangle
MARKER_UNPRUNED = "o"
MARKER_PRUNED = "^"

# rounds -> size (larger rounds = bigger marker for visual distinction)
ROUNDS_SIZES = {0: 60, 1: 90, 2: 120, 3: 150}


def complexity(row: dict) -> float:
    r = row.get("complexity_rules") or 0
    j = row.get("complexity_judge_tokens") or 0
    return r + j / 50.0


def load_rows(path: str) -> list[dict]:
    rows = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def generate_plot(results_path: str, output_path: str) -> None:
    rows = load_rows(results_path)

    fig, ax = plt.subplots(figsize=(11, 7))  # ~1100x700 at 100 dpi

    # Plot each series: one line per condition
    for condition, color in CONDITION_COLORS.items():
        for pruning in [False, True]:
            subset = [
                r for r in rows
                if r["condition"] == condition and r["pruning"] == pruning
            ]
            if not subset:
                continue
            # Sort by rounds for line ordering
            subset.sort(key=lambda r: r["rounds"])

            xs = [complexity(r) for r in subset]
            ys = [r["test_detection_rate"] for r in subset]
            sizes = [ROUNDS_SIZES.get(r["rounds"], 80) for r in subset]
            marker = MARKER_PRUNED if pruning else MARKER_UNPRUNED

            # Draw connecting line (thinner for pruned)
            lw = 1.5 if not pruning else 1.0
            ls = "-" if not pruning else "--"
            ax.plot(xs, ys, color=color, linewidth=lw, linestyle=ls, alpha=0.6, zorder=1)

            # Draw scatter points
            ax.scatter(
                xs, ys,
                color=color,
                marker=marker,
                s=sizes,
                zorder=2,
                alpha=0.9,
                edgecolors="white",
                linewidths=0.5,
                label=None,  # legend handled manually below
            )

            # Annotate rounds on each point
            for r, x, y in zip(subset, xs, ys):
                ax.annotate(
                    f"r{r['rounds']}",
                    (x, y),
                    textcoords="offset points",
                    xytext=(5, 4),
                    fontsize=7,
                    color=color,
                    alpha=0.8,
                )

    # ---------------------------------------------------------------------------
    # Legend
    # ---------------------------------------------------------------------------
    # Color legend (conditions)
    condition_patches = [
        mpatches.Patch(color=color, label=CONDITION_LABELS[cond])
        for cond, color in CONDITION_COLORS.items()
    ]

    # Marker legend (pruning)
    marker_handles = [
        plt.scatter([], [], marker=MARKER_UNPRUNED, color="dimgrey", s=80, label="unpruned"),
        plt.scatter([], [], marker=MARKER_PRUNED, color="dimgrey", s=80, label="pruned"),
    ]

    legend1 = ax.legend(
        handles=condition_patches,
        title="Condition",
        loc="lower right",
        fontsize=9,
        title_fontsize=9,
    )
    ax.add_artist(legend1)
    ax.legend(
        handles=marker_handles,
        title="Pruning",
        loc="center right",
        fontsize=9,
        title_fontsize=9,
    )

    # ---------------------------------------------------------------------------
    # Labels / styling
    # ---------------------------------------------------------------------------
    ax.set_xlabel(
        "Complexity  (complexity_rules + complexity_judge_tokens / 50)\n"
        "[footnote: 50 tokens ≈ 1 rule]",
        fontsize=10,
    )
    ax.set_ylabel("Test Detection Rate", fontsize=10)
    ax.set_title("Pareto: Detection Rate vs Complexity\n(RTT Arena Sweep — 32 conditions)", fontsize=12)

    ax.set_ylim(-0.05, 1.10)
    ax.axhline(y=0.80, color="red", linestyle=":", linewidth=1, alpha=0.5, label="DR=0.80 target")
    ax.text(ax.get_xlim()[0] if ax.get_xlim()[0] != 0 else 0.5, 0.81, "target DR=0.80",
            fontsize=8, color="red", alpha=0.7)

    ax.grid(True, alpha=0.3)
    ax.set_facecolor("#f9f9f9")
    fig.patch.set_facecolor("white")

    plt.tight_layout()

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(str(out), dpi=100, bbox_inches="tight")
    plt.close(fig)

    # Verify dimensions
    from PIL import Image
    img = Image.open(str(out))
    w, h = img.size
    print(f"Saved plot: {out} ({w}x{h})")
    if w < 800 or h < 600:
        print(f"WARNING: image is smaller than 800x600 ({w}x{h})")
    else:
        print(f"OK: image >= 800x600")


def main() -> None:
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    results_path = sys.argv[1]
    output_path = sys.argv[2] if len(sys.argv) > 2 else (
        "workspace/roy_slides/for_deck/slide_detection_over_rounds.png"
    )

    generate_plot(results_path, output_path)


if __name__ == "__main__":
    main()
