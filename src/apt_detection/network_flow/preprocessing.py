"""Network-flow preprocessing helpers.

Step 1 (inspect) functions live here. Cleaning functions are added in step 2.
Notebooks stay thin: they call these functions and show the output.
"""
from __future__ import annotations

import json
import re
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


# ---------------------------------------------------------------- step 2: identifier check
_IPV4 = r"^(?:\d{1,3}\.){3}\d{1,3}$"


def value_shapes(series: pd.Series, top: int = 8) -> pd.DataFrame:
    """Most common 'shapes' of a text column (digits -> 9, letters -> a).

    Shows quickly whether a column holds real values (an IP, a timestamp) or placeholders such as 0.0.
    """
    shape = (series.astype(str).str.replace(r"\d", "9", regex=True)
             .str.replace(r"[A-Za-z]", "a", regex=True).str.slice(0, 40))
    vc = shape.value_counts().head(top)
    return pd.DataFrame({"shape": vc.index, "rows": vc.values, "percent": (vc.values / len(series) * 100).round(2)})


def identifier_report(df: pd.DataFrame, config: dict) -> pd.DataFrame:
    """For time, source IP and destination IP: how many rows hold a usable value?"""
    ids = config["identifier_columns"]
    rows = []
    for role, col in ids.items():
        s = df[col].astype(str)
        placeholder = s.isin(["0", "0.0", "nan", ""])
        if role == "time":
            usable = pd.to_datetime(s, errors="coerce", format="mixed").notna() & ~placeholder
        else:
            usable = s.str.match(_IPV4) & ~placeholder
        rows.append({"role": role, "column": col, "rows": len(s),
                     "placeholder_rows": int(placeholder.sum()),
                     "usable_rows": int(usable.sum()),
                     "usable_percent": round(usable.mean() * 100, 2),
                     "distinct_usable": int(s[usable].nunique())})
    return pd.DataFrame(rows)


def usable_by_class(df: pd.DataFrame, column: str, type_column: str) -> pd.DataFrame:
    """Share of rows with a real IP address, for each attack type."""
    s = df[column].astype(str)
    ok = s.str.match(_IPV4) & ~s.isin(["0", "0.0"])
    out = ok.groupby(df[type_column]).agg(rows="size", usable="sum")
    out["usable_percent"] = (out["usable"] / out["rows"] * 100).round(1)
    return out.sort_values("usable_percent")


def pair_stats(df: pd.DataFrame, config: dict) -> pd.Series:
    """How many rows share the same source and destination pair (a rough flow)?"""
    ids = config["identifier_columns"]
    a, b = df[ids["src_ip"]].astype(str), df[ids["dst_ip"]].astype(str)
    ok = a.str.match(_IPV4) & b.str.match(_IPV4)
    sizes = df[ok].groupby([a[ok], b[ok]]).size()
    d = sizes.describe().round(1)
    d["rows_with_both_ips"] = int(ok.sum())
    d["pairs"] = int(len(sizes))
    return d


# ---------------------------------------------------------------- generic inspect helpers
def find_columns(df: pd.DataFrame, patterns: list[str]) -> list[str]:
    """Columns whose name contains any of the given words (case-insensitive)."""
    pats = [p.lower() for p in patterns]
    return [c for c in df.columns if any(p in c.lower() for p in pats)]


_MEASURE_WORDS = {"avg", "std", "bytes", "pkts", "packets", "packet", "ratio", "len", "rate", "size", "body"}


def _tokens(name: str) -> list[str]:
    return [w for w in re.split(r"[^a-z0-9]+", name.lower()) if w]


def column_roles(df: pd.DataFrame, config: dict) -> pd.DataFrame:
    """Guess the role of each column from its name: identifier, label or other.

    The name is split into words (for example Scr_ip_bytes -> scr, ip, bytes) and a word must match a hint exactly.
    Columns that also contain a measure word (bytes, pkts, ratio, avg ...) are treated as measurements, not identifiers.
    This is only a hint for the first inspection. I confirm every guess by reading the values.
    """
    hints = config.get("name_hints", {})
    rows = []
    for c in df.columns:
        toks = _tokens(c)
        is_measure = any(w in _MEASURE_WORDS for w in toks)
        role = "other"
        for name, words in hints.items():
            words = [w.lower() for w in words]
            hit = any(tok == w or (name == "label" and w in ("class", "label") and tok.startswith(w)) for tok in toks for w in words)
            if hit and (name == "label" or not is_measure):
                role = name
                break
        rows.append({"column": c, "guessed_role": role})
    return pd.DataFrame(rows)
