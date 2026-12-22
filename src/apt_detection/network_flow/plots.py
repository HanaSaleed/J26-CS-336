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


def plot_split_distribution(summary, parts: list[str], title: str, save_as: str | Path | None = None):
    """Stacked horizontal bars: for every class, how many rows went to train, test and validate."""
    colours = {"train": BLUE, "test": "#E0A030", "validate": GREY}
    summary = summary.sort_values("total")
    fig, ax = plt.subplots(figsize=(9, 0.42 * len(summary) + 1.8))
    left = None
    for name in parts:
        vals = summary[name].to_numpy()
        base = left if left is not None else 0 * vals
        ax.barh(summary.index.astype(str), vals, left=base, color=colours.get(name, GREY), label=name)
        left = base + vals
    for y, total in enumerate(summary["total"]):
        ax.text(total, y, f" {total:,}", va="center", fontsize=8)
    ax.set_xlabel("number of rows after cleaning")
    ax.set_title(title)
    ax.legend(loc="lower right")
    ax.margins(x=0.12)
    fig.tight_layout()
    if save_as:
        Path(save_as).parent.mkdir(parents=True, exist_ok=True)
        fig.savefig(save_as, dpi=130)
    return fig


STATUS_COLOURS = {"covered": BLUE, "derived": "#E0A030", "gap": RED}


def plot_information_coverage(coverage, title: str, save_as: str | Path | None = None):
    """One bar for every information need: blue = a column gives it, amber = can be calculated, red = gap."""
    cov = coverage.iloc[::-1]
    fig, ax = plt.subplots(figsize=(9, 0.42 * len(cov) + 1.6))
    ax.barh(cov["need"].str.slice(0, 60), [1] * len(cov), color=[STATUS_COLOURS[s] for s in cov["status"]])
    for y, (status, cols) in enumerate(zip(cov["status"], cov["columns"].where(cov["columns"] != "", cov["derived_from"]))):
        n = len([c for c in str(cols).split(", ") if c])
        label = {"covered": f"{n} column(s)", "derived": f"calculated from {n} column(s)", "gap": "gap"}[status]
        ax.text(0.02, y, label, va="center", color="white", fontsize=8, fontweight="bold")
    ax.set_xticks([])
    ax.set_xlim(0, 1)
    ax.set_title(title)
    from matplotlib.patches import Patch
    ax.legend(handles=[Patch(color=c, label=l) for l, c in (("a column gives it", BLUE), ("calculated from other columns", "#E0A030"), ("gap", RED))],
              loc="upper center", bbox_to_anchor=(0.5, -0.02), ncol=3, fontsize=8, frameon=False)
    fig.tight_layout()
    if save_as:
        Path(save_as).parent.mkdir(parents=True, exist_ok=True)
        fig.savefig(save_as, dpi=130)
    return fig


def plot_one_column_screening(table, baseline: float, limit: float, title: str, top: int = 15, save_as: str | Path | None = None):
    """Accuracy of the best single columns. The dashed lines show always-the-bigger-class and the shortcut limit."""
    t = table.head(top).iloc[::-1]
    fig, ax = plt.subplots(figsize=(9, 0.38 * len(t) + 1.8))
    ax.barh(t["column"].astype(str), t["alone_accuracy_percent"], color=[RED if v >= limit else BLUE for v in t["alone_accuracy_percent"]])
    for y, v in enumerate(t["alone_accuracy_percent"]):
        ax.text(v, y, f" {v}%", va="center", fontsize=8)
    ax.axvline(baseline, color=GREY, linestyle="--", label=f"always the bigger class ({baseline}%)")
    ax.axvline(limit, color=RED, linestyle=":", label=f"shortcut limit ({limit}%)")
    ax.set_xlim(0, 105)
    ax.set_xlabel("accuracy of one column alone on a throw-away 70 / 30 split of the raw file (%)")
    ax.set_title(title)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.14), ncol=2, fontsize=8, frameon=False)
    fig.tight_layout()
    if save_as:
        Path(save_as).parent.mkdir(parents=True, exist_ok=True)
        fig.savefig(save_as, dpi=130, bbox_inches="tight")
    return fig


def plot_feature_importance(table, compact: list[str], title: str, top: int = 25, save_as: str | Path | None = None):
    """Random Forest importance of the best features. Blue = in the compact set, grey = only in the full set."""
    t = table.head(top).iloc[::-1]
    fig, ax = plt.subplots(figsize=(9, 0.32 * len(t) + 1.6))
    ax.barh(t["feature"].astype(str), t["importance"], color=[BLUE if f in compact else GREY for f in t["feature"]])
    ax.set_xlabel("importance (Random Forest on the train part)")
    ax.set_title(title)
    from matplotlib.patches import Patch
    ax.legend(handles=[Patch(color=BLUE, label="compact set"), Patch(color=GREY, label="full set only")], loc="lower right", fontsize=8)
    fig.tight_layout()
    if save_as:
        Path(save_as).parent.mkdir(parents=True, exist_ok=True)
        fig.savefig(save_as, dpi=130)
    return fig
