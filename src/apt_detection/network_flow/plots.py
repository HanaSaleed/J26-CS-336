"""Figures for the network-flow notebooks (one function per figure, added step by step)."""
from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt

BLUE, RED, GREY = "#2E6FB7", "#C0392B", "#7F8C8D"


def plot_class_distribution(counts, label_col: str, title: str, save_as: str | Path | None = None):
    """Horizontal bar chart of class counts; the benign class is blue, attacks are red."""
    counts = counts.sort_values("count")
    colors = [BLUE if str(v).lower() in ("normal", "benign", "0") else RED for v in counts[label_col]]
    fig, ax = plt.subplots(figsize=(8, 0.4 * len(counts) + 1.5))
    ax.barh(counts[label_col].astype(str), counts["count"], color=colors)
    for y, (n, p) in enumerate(zip(counts["count"], counts["percent"])):
        ax.text(n, y, f" {n:,} ({p}%)", va="center", fontsize=8)
    ax.set_xlabel("number of rows")
    ax.set_title(title)
    ax.margins(x=0.18)
    fig.tight_layout()
    if save_as:
        Path(save_as).parent.mkdir(parents=True, exist_ok=True)
        fig.savefig(save_as, dpi=130)
    return fig
