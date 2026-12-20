"""Network-flow preprocessing helpers.

Step 1 (inspect) functions live here. Cleaning functions are added in step 2.
Notebooks stay thin: they call these functions and show the output.
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd

REPO_ROOT = Path(__file__).resolve().parents[3]


def load_config(dataset: str = "edge_iiotset") -> dict:
    """Read configs/network_flow/<dataset>.json (one config per dataset)."""
    with open(REPO_ROOT / "configs" / "network_flow" / f"{dataset}.json", encoding="utf-8") as f:
        return json.load(f)


def load_raw(config: dict) -> pd.DataFrame:
    """Read the raw CSV named in the config (path is relative to the repo root)."""
    path = (REPO_ROOT / config["raw_path"]).resolve()
    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {path}")
    return pd.read_csv(path, low_memory=False)


def class_counts(df: pd.DataFrame, column: str) -> pd.DataFrame:
    """Count and percentage for each value of a label column."""
    counts = df[column].value_counts(dropna=False)
    return pd.DataFrame({column: counts.index, "count": counts.values,
                         "percent": (counts.values / len(df) * 100).round(2)})


def column_summary(df: pd.DataFrame) -> pd.DataFrame:
    """One row per column: type, number of unique values, missing values, one example."""
    rows = []
    for c in df.columns:
        s = df[c]
        rows.append({
            "column": c,
            "dtype": str(s.dtype),
            "unique": int(s.nunique(dropna=True)),
            "missing": int(s.isna().sum()),
            "example": str(s.dropna().iloc[0])[:40] if s.notna().any() else "",
        })
    return pd.DataFrame(rows)


def data_quality(df: pd.DataFrame, label_columns: list[str]) -> dict:
    """Duplicates, missing and infinite values. Report only; nothing is changed."""
    features = [c for c in df.columns if c not in label_columns]
    numeric = df.select_dtypes("number")
    return {
        "rows": int(len(df)),
        "columns": int(df.shape[1]),
        "duplicate_rows": int(df.duplicated().sum()),
        "duplicate_rows_ignoring_labels": int(df.duplicated(subset=features).sum()),
        "missing_values": int(df.isna().sum().sum()),
        "infinite_values": int(np.isinf(numeric).sum().sum()),
    }


def drop_candidates_present(df: pd.DataFrame, config: dict) -> pd.DataFrame:
    """Show which planned drop or review columns exist in the file, with sample values."""
    rows = []
    for kind, cols in (("drop", config["drop_candidates"]), ("review", config["review_columns"])):
        for c in cols:
            present = c in df.columns
            rows.append({
                "column": c, "plan": kind, "in_file": present,
                "unique": int(df[c].nunique()) if present else None,
                "sample": df[c].astype(str).head(2).tolist() if present else [],
            })
    return pd.DataFrame(rows)


def feature_availability(df: pd.DataFrame, config: dict) -> pd.DataFrame:
    """Can each proposal feature be built from the columns we are allowed to keep?

    A column counts as usable only if it is in the file, is not on the drop list
    and has more than one distinct value (a constant column carries no information).

    status:
      available        every needed column is usable
      partly available some needed columns are usable
      blocked by drop  the only columns that could give it are on the drop list
      constant         the columns exist but never change
      missing          the columns are not in the file
    """
    dropped = set(config["drop_candidates"])
    rows = []
    for feature, spec in config["proposal_features"].items():
        need = spec["columns"]
        in_file = [c for c in need if c in df.columns]
        kept = [c for c in in_file if c not in dropped]
        usable = [c for c in kept if df[c].nunique(dropna=True) > 1]
        constant = [c for c in kept if c not in usable]
        if need and len(usable) == len(need):
            status = "available"
        elif usable:
            status = "partly available"
        elif kept:
            status = "constant"
        elif in_file:
            status = "blocked by drop"
        else:
            status = "missing"
        rows.append({"proposal_feature": feature, "status": status,
                     "usable_columns": ", ".join(usable),
                     "constant_columns": ", ".join(constant),
                     "dropped_columns": ", ".join(c for c in in_file if c in dropped),
                     "not_in_file": ", ".join(c for c in need if c not in df.columns),
                     "note": spec.get("note", "")})
    return pd.DataFrame(rows)
