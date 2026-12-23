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
_IPV6 = r"^[0-9a-fA-F:]*:[0-9a-fA-F:]*$"
_PLACEHOLDERS = ["0", "0.0", "nan", "", "-"]


def _is_ip(s: pd.Series, ipv6: bool = False) -> pd.Series:
    """True where a text value is a real IP address (IPv4, and IPv6 when ipv6=True) and not a placeholder."""
    missing = s.isna()
    s = s.astype(str).str.strip()
    ok = s.str.match(_IPV4).fillna(False).astype(bool)
    if ipv6:
        ok = ok | ((s.str.count(":") >= 2) & s.str.match(_IPV6).fillna(False).astype(bool))
    return ok & ~s.isin(_PLACEHOLDERS) & ~missing


def _to_seconds(series: pd.Series) -> pd.Series:
    """Turn a time column into seconds since 1970 (NaN where the value is not a real time).

    Handles epoch seconds (1578540956), epoch milliseconds and date or time text.
    """
    s = series.astype(str).str.strip()
    num = pd.to_numeric(s, errors="coerce")
    sec = pd.Series(np.nan, index=series.index, dtype="float64")
    is_ms = num >= 1e11
    is_sec = (num >= 1e8) & ~is_ms
    sec[is_sec] = num[is_sec]
    sec[is_ms] = num[is_ms] / 1000.0
    text = num.isna() & ~s.isin(_PLACEHOLDERS)
    if text.any():
        unique = pd.Series(s[text].unique())          # parse each distinct text once (much faster)
        parsed = (pd.to_datetime(unique, errors="coerce", format="mixed") - pd.Timestamp("1970-01-01")).dt.total_seconds()
        sec[text] = s[text].map(dict(zip(unique, parsed)))
    return sec


def value_shapes(series: pd.Series, top: int = 8) -> pd.DataFrame:
    """Most common 'shapes' of a text column (digits -> 9, letters -> a).

    Shows quickly whether a column holds real values (an IP, a timestamp) or placeholders such as 0.0.
    """
    shape = (series.astype(str).str.replace(r"\d", "9", regex=True)
             .str.replace(r"[A-Za-z]", "a", regex=True).str.slice(0, 40))
    vc = shape.value_counts().head(top)
    return pd.DataFrame({"shape": vc.index, "rows": vc.values, "percent": (vc.values / len(series) * 100).round(2)})


def identifier_report(df: pd.DataFrame, config: dict) -> pd.DataFrame:
    """For every identifier column (time, date, source IP, destination IP): how many rows hold a usable value?

    The roles come from config["identifier_columns"]. Roles named time or date are checked as times,
    all other roles as IP addresses. Set "allow_ipv6": true in the config when the file holds IPv6 addresses.
    """
    ipv6 = bool(config.get("allow_ipv6", False))
    rows = []
    for role, col in config["identifier_columns"].items():
        s = df[col].astype(str)
        placeholder = s.str.strip().isin(_PLACEHOLDERS) | df[col].isna()
        if role in ("time", "date"):
            usable = _to_seconds(df[col]).notna() & ~placeholder
            rest = ~usable & ~placeholder                 # last chance: any other text that Python can read as a date
            if rest.any():
                usable[rest] = pd.to_datetime(s[rest], errors="coerce", format="mixed").notna()
        else:
            usable = _is_ip(s, ipv6)
        rows.append({"role": role, "column": col, "rows": len(s),
                     "placeholder_rows": int(placeholder.sum()),
                     "usable_rows": int(usable.sum()),
                     "usable_percent": round(usable.mean() * 100, 2),
                     "distinct_usable": int(s[usable].nunique())})
    return pd.DataFrame(rows)


def usable_by_class(df: pd.DataFrame, column: str, type_column: str, ipv6: bool = False) -> pd.DataFrame:
    """Share of rows with a real IP address, for each attack type."""
    ok = _is_ip(df[column], ipv6)
    out = ok.groupby(df[type_column]).agg(rows="size", usable="sum")
    out["usable_percent"] = (out["usable"] / out["rows"] * 100).round(1)
    return out.sort_values("usable_percent")


def pair_stats(df: pd.DataFrame, config: dict) -> pd.Series:
    """How many rows share the same source and destination pair (a rough flow)?"""
    ids = config["identifier_columns"]
    ipv6 = bool(config.get("allow_ipv6", False))
    a, b = df[ids["src_ip"]].astype(str), df[ids["dst_ip"]].astype(str)
    ok = _is_ip(a, ipv6) & _is_ip(b, ipv6)
    sizes = df[ok].groupby([a[ok], b[ok]]).size()
    d = sizes.describe().round(1)
    d["rows_with_both_ips"] = int(ok.sum())
    d["pairs"] = int(len(sizes))
    d["largest_pair_percent"] = round(float(sizes.max()) / max(int(ok.sum()), 1) * 100, 1)
    return d


def ip_exclusivity_by_class(df: pd.DataFrame, column: str, class_column: str, ipv6: bool = False) -> pd.DataFrame:
    """For each class: how many rows have an IP address that never appears in any other class?

    If this share is high, the IP address alone would tell the model the answer (a shortcut), so the
    IP columns must never be model inputs.
    """
    ok = _is_ip(df[column], ipv6)
    d = pd.DataFrame({"ip": df.loc[ok, column].astype(str), "cls": df.loc[ok, class_column].astype(str)})
    d["exclusive"] = d.groupby("ip")["cls"].transform("nunique") == 1
    out = d.groupby("cls").agg(rows=("ip", "size"), distinct_ips=("ip", "nunique"), exclusive_rows=("exclusive", "sum"))
    out["exclusive_percent"] = (out["exclusive_rows"] / out["rows"] * 100).round(1)
    return out.sort_values("exclusive_percent", ascending=False)


def ip_exclusivity_summary(df: pd.DataFrame, config: dict) -> pd.DataFrame:
    """One line for each IP column and each label column: share of rows whose IP is seen in one class only."""
    ipv6 = bool(config.get("allow_ipv6", False))
    ids = config["identifier_columns"]
    rows = []
    for role in ("src_ip", "dst_ip"):
        if role not in ids:
            continue
        for kind, cls in (("binary label", config["label_column"]), ("attack type", config["attack_type_column"])):
            t = ip_exclusivity_by_class(df, ids[role], cls, ipv6)
            rows.append({"ip_column": ids[role], "classes_by": kind + " (" + cls + ")",
                         "distinct_ips": int(df.loc[_is_ip(df[ids[role]], ipv6), ids[role]].nunique()),
                         "rows_checked": int(t["rows"].sum()),
                         "rows_with_exclusive_ip": int(t["exclusive_rows"].sum()),
                         "exclusive_percent": round(float(t["exclusive_rows"].sum() / t["rows"].sum() * 100), 1)})
    return pd.DataFrame(rows)


def time_span(df: pd.DataFrame, config: dict) -> pd.Series:
    """First and last time in the file, and how many rows fall in the same second."""
    sec = _to_seconds(df[config["identifier_columns"]["time"]]).dropna()
    per_second = sec.round().value_counts()
    return pd.Series({
        "rows_with_time": int(len(sec)),
        "first": str(pd.to_datetime(sec.min(), unit="s")),
        "last": str(pd.to_datetime(sec.max(), unit="s")),
        "days": round((sec.max() - sec.min()) / 86400, 2),
        "distinct_seconds": int(len(per_second)),
        "median_rows_per_second": float(per_second.median()),
        "max_rows_per_second": int(per_second.max()),
    })


def window_stats(df: pd.DataFrame, config: dict, seconds: int = 60) -> pd.Series:
    """Can I group flow records by source IP and a time window to build window features?

    Window features (destination-address diversity, periodic communication) need several records
    from the same source inside one window. This counts how often that happens.
    """
    ids = config["identifier_columns"]
    ipv6 = bool(config.get("allow_ipv6", False))
    sec = _to_seconds(df[ids["time"]])
    src, dst = df[ids["src_ip"]].astype(str), df[ids["dst_ip"]].astype(str)
    ok = sec.notna() & _is_ip(src, ipv6)
    win = (sec[ok] // seconds).astype("int64")
    g = df[ok].groupby([src[ok], win])
    size = g.size()
    in_big = size[size >= 5].sum()
    out = {"window_seconds": seconds, "rows_used": int(ok.sum()), "groups": int(len(size)),
           "median_rows_per_group": float(size.median()), "max_rows_per_group": int(size.max()),
           "rows_in_groups_of_5_or_more_percent": round(float(in_big / max(int(ok.sum()), 1) * 100), 1)}
    ok_dst = _is_ip(dst, ipv6)[ok]
    if ok_dst.any():
        distinct = df[ok][ok_dst].groupby([src[ok][ok_dst], win[ok_dst]])[ids["dst_ip"]].nunique()
        out["median_distinct_destinations"] = float(distinct.median())
        out["max_distinct_destinations"] = int(distinct.max())
    return pd.Series(out)


# ---------------------------------------------------------------- step 3: clean and split
def drop_columns(df: pd.DataFrame, columns: list[str]) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Drop the listed columns that exist. Returns the smaller frame and a table of what happened."""
    present = [c for c in columns if c in df.columns]
    table = pd.DataFrame({"column": columns, "in_file": [c in df.columns for c in columns]})
    return df.drop(columns=present), table


def numeric_like_report(df: pd.DataFrame, skip: list[str] | None = None) -> pd.DataFrame:
    """For every text column: how many values can be read as a number, and what the other values look like."""
    skip = set(skip or [])
    rows = []
    for c in df.columns:
        if c in skip or pd.api.types.is_numeric_dtype(df[c]):
            continue
        s = df[c]
        num = pd.to_numeric(s, errors="coerce")
        bad = s[num.isna() & s.notna()]
        rows.append({"column": c, "unique": int(s.nunique()),
                     "numeric_percent": round(float(num.notna().mean() * 100), 2),
                     "non_numeric_examples": ", ".join(bad.astype(str).value_counts().head(3).index)})
    return pd.DataFrame(rows).sort_values("numeric_percent", ascending=False).reset_index(drop=True)


def to_numeric_columns(df: pd.DataFrame, columns: list[str]) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Convert text columns to numbers. A value that is not a number becomes missing (NaN) and is counted."""
    out = df.copy()
    rows = []
    for c in columns:
        before = int(out[c].isna().sum())
        out[c] = pd.to_numeric(out[c], errors="coerce")
        rows.append({"column": c, "missing_before": before, "missing_after": int(out[c].isna().sum()),
                     "new_missing": int(out[c].isna().sum()) - before})
    return out, pd.DataFrame(rows)


def column_relevance(columns: list[str], keep: dict[str, list[str]], drop: dict[str, list[str]], labels: list[str]) -> pd.DataFrame:
    """One row for every column of the file: kept (with the information need it gives), dropped (with the reason) or label.

    A column can give more than one information need (for example the length of a packet is its size and its byte count).
    Then the needs are joined with "; ". A column that is in none of the lists is "not reviewed". The notebook stops
    on such a column, so no column is kept or dropped by accident.
    """
    decision: dict[str, tuple[str, str]] = {}
    for group, cols in keep.items():
        for c in cols:
            decision[c] = ("keep", group if c not in decision else decision[c][1] + "; " + group)
    for reason, cols in drop.items():
        for c in cols:
            if c in decision:
                raise ValueError(f"{c} is in the keep list and in the drop list")
            decision[c] = ("drop", reason)
    for c in labels:
        decision[c] = ("label", "label")
    rows = [{"column": c, "decision": decision.get(c, ("not reviewed", ""))[0], "group_or_reason": decision.get(c, ("", ""))[1]}
            for c in columns]
    return pd.DataFrame(rows)


def keep_from_map(information_map: dict) -> dict[str, list[str]]:
    """information_map (need id -> {"columns": [...]}) as a plain need -> columns dictionary, empty needs left out."""
    return {need: spec["columns"] for need, spec in information_map.items() if spec.get("columns")}


def normalise_placeholders(df: pd.DataFrame, columns: list[str], values: list[str], replace_with: str = "none") -> tuple[pd.DataFrame, pd.DataFrame]:
    """Write every "no value" spelling (for example 0 and 0.0) the same way, and count how many rows changed per class.

    The same empty field can be written in different ways by different capture tools. If the spelling follows the class,
    a model can read the class from the spelling instead of from the behaviour.
    """
    out = df.copy()
    rows = []
    for c in columns:
        s = out[c].astype("string").str.strip()
        empty = s.isin(values) | s.isna()
        rows.append({"column": c, "spellings": ", ".join(sorted(s[s.isin(values)].dropna().unique())),
                     "rows_changed": int(empty.sum()), "share_percent": round(float(empty.mean() * 100), 2)})
        out[c] = s.mask(empty, replace_with).astype(object)
    return out, pd.DataFrame(rows)


def screen_single_columns(train: pd.DataFrame, test: pd.DataFrame, class_column: str, normal_value: str = "Normal",
                          skip: list[str] | None = None, max_bins: int = 40) -> tuple[pd.DataFrame, float]:
    """How well does ONE column alone tell attack from normal? Learned on train, scored on test.

    Numbers are cut into bins, every bin votes for the majority class of train. A column that reaches almost 100%
    on its own is a shortcut: the model would read the answer from one field and learn no behaviour.
    Returns the table (best column first) and the accuracy of always saying the bigger class.
    """
    y_tr = (train[class_column] != normal_value).astype(int).to_numpy()
    y_te = (test[class_column] != normal_value).astype(int).to_numpy()
    baseline = float(max(y_te.mean(), 1 - y_te.mean()) * 100)
    skip = set(skip or []) | {class_column}
    rows = []
    for c in train.columns:
        if c in skip:
            continue
        a, b = train[c], test[c]
        if pd.api.types.is_numeric_dtype(a) and a.nunique() > 30:
            num = pd.to_numeric(a, errors="coerce")
            edges = np.unique(np.nanquantile(num, np.linspace(0, 1, max_bins + 1)))
            ka = pd.Series(np.digitize(num, edges), index=a.index).astype(str).where(num.notna(), "missing")
            nb = pd.to_numeric(b, errors="coerce")
            kb = pd.Series(np.digitize(nb, edges), index=b.index).astype(str).where(nb.notna(), "missing")
        else:
            ka, kb = a.astype(str), b.astype(str)
        vote = pd.Series(y_tr).groupby(ka.to_numpy()).mean()
        pred = kb.map(vote).fillna(y_tr.mean()).to_numpy() > 0.5
        rows.append({"column": c, "unique_values": int(a.nunique()), "alone_accuracy_percent": round(float((pred == y_te).mean() * 100), 1)})
    table = pd.DataFrame(rows).sort_values("alone_accuracy_percent", ascending=False).reset_index(drop=True)
    return table, round(baseline, 1)


def remove_invalid_rows(df: pd.DataFrame, column: str, bad_values: list, type_column: str) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Remove rows whose `column` holds a placeholder such as "?". Counts what each class lost."""
    bad = df[column].isin(bad_values)
    removed = df.loc[bad, type_column].value_counts()
    table = pd.DataFrame({"before": df[type_column].value_counts(), "removed": removed}).fillna(0).astype(int)
    table["removed_percent"] = (table["removed"] / table["before"] * 100).round(2)
    table.index.name = type_column
    return df.loc[~bad].reset_index(drop=True), table[table["removed"] > 0].sort_values("removed", ascending=False)


def to_flag_columns(df: pd.DataFrame, columns: list[str]) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Turn TRUE / FALSE columns (text or bool) into 0 / 1. Anything else would become missing and is counted."""
    out = df.copy()
    rows = []
    for c in columns:
        s = out[c]
        if pd.api.types.is_bool_dtype(s):
            flag = s.astype("int8")
        else:
            flag = s.astype("string").str.strip().str.upper().map({"TRUE": 1, "FALSE": 0, "1": 1, "0": 0})
        rows.append({"column": c, "ones_percent": round(float(flag.mean() * 100), 2), "not_a_flag": int(flag.isna().sum())})
        out[c] = flag.astype("float64") if flag.isna().any() else flag.astype("int8")
    return out, pd.DataFrame(rows)


def missing_by_class(df: pd.DataFrame, class_column: str) -> pd.DataFrame:
    """Percent of missing values per class, for the columns that have any. The last row is all rows together."""
    cols = [c for c in df.columns if c != class_column and df[c].isna().any()]
    table = df[cols].isna().groupby(df[class_column]).mean().mul(100).round(1)
    table.loc["ALL rows"] = (df[cols].isna().mean() * 100).round(1)
    return table


def placeholder_by_class(df: pd.DataFrame, columns: list[str], value: str, class_column: str) -> pd.DataFrame:
    """Percent of rows that hold the placeholder `value` (for example "-") in each column, for every class.
    The last row is all rows together. A placeholder is a way to say "no value", so a different share in each class is information."""
    cols = [c for c in columns if c in df.columns]
    flags = df[cols].astype(str).eq(value)
    table = flags.groupby(df[class_column]).mean().mul(100).round(1)
    table.loc["ALL rows"] = (flags.mean() * 100).round(1)
    return table


def remove_duplicates(df: pd.DataFrame, type_column: str) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Remove exact duplicate rows (all remaining columns, labels included) and count the loss per class."""
    clean = df.drop_duplicates().reset_index(drop=True)
    before = df[type_column].value_counts()
    after = clean[type_column].value_counts()
    table = pd.DataFrame({"before": before, "after": after}).fillna(0).astype(int)
    table["removed"] = table["before"] - table["after"]
    table["removed_percent"] = (table["removed"] / table["before"] * 100).round(2)
    table.index.name = type_column
    return clean, table.sort_values("removed", ascending=False)


def feature_conflicts(df: pd.DataFrame, label_columns: list[str], type_column: str) -> int:
    """Rows whose feature values are identical to another row that has a different attack type."""
    features = [c for c in df.columns if c not in label_columns]
    key = pd.util.hash_pandas_object(df[features], index=False)
    n_types = df.groupby(key)[type_column].transform("nunique")
    return int((n_types > 1).sum())


def stratified_split(df: pd.DataFrame, class_column: str, fractions: dict[str, float], seed: int = 42) -> dict[str, pd.DataFrame]:
    """Split into train / test / validate with the same class shares in each part.

    Every class (attack type) is shuffled with a fixed seed and cut by the fractions, so small classes
    such as MITM appear in every part. Rows are never copied between parts.
    """
    names = list(fractions)
    if abs(sum(fractions.values()) - 1.0) > 1e-9:
        raise ValueError("fractions must add up to 1")
    rng = np.random.default_rng(seed)
    parts: dict[str, list[np.ndarray]] = {n: [] for n in names}
    for _, pos in df.groupby(class_column, sort=True).indices.items():
        pos = rng.permutation(pos)
        n = len(pos)
        cut, start = [], 0
        for name in names[:-1]:
            size = int(round(fractions[name] * n))
            cut.append(pos[start:start + size])
            start += size
        cut.append(pos[start:])
        for name, chunk in zip(names, cut):
            parts[name].append(chunk)
    out = {}
    for name, chunks in parts.items():
        idx = rng.permutation(np.concatenate(chunks))
        out[name] = df.iloc[idx].reset_index(drop=True)
    return out


def split_summary(parts: dict[str, pd.DataFrame], class_column: str) -> pd.DataFrame:
    """Rows of each class in each part, with the share of the class that went to each part."""
    counts = pd.DataFrame({name: p[class_column].value_counts() for name, p in parts.items()}).fillna(0).astype(int)
    counts["total"] = counts.sum(axis=1)
    for name in parts:
        counts[f"{name}_percent"] = (counts[name] / counts["total"] * 100).round(1)
    counts.index.name = class_column
    return counts.sort_values("total", ascending=False)


def split_composition(parts: dict[str, pd.DataFrame], class_column: str, normal_value: str = "Normal") -> pd.DataFrame:
    """Percentage of each class inside each part, so the parts can be compared side by side.

    The last column shows the biggest difference between the parts, in percentage points.
    Two extra rows at the bottom give the normal and attack share of every part.
    """
    table = pd.DataFrame({name: p[class_column].value_counts(normalize=True).mul(100) for name, p in parts.items()}).fillna(0)
    table = table.sort_values(next(iter(parts)), ascending=False)
    table["max_difference"] = table.max(axis=1) - table.min(axis=1)
    table = table.round(2)
    normal = pd.Series({n: (p[class_column] == normal_value).mean() * 100 for n, p in parts.items()})
    ratio = pd.DataFrame([normal, 100 - normal], index=["ALL normal", "ALL attacks"]).round(2)
    ratio["max_difference"] = (ratio.max(axis=1) - ratio.min(axis=1)).round(2)
    return pd.concat([table, ratio])


def check_saved_csv(path, part: pd.DataFrame, class_column: str) -> dict:
    """Read a saved CSV back and compare it with the part in memory (shape, columns, class counts)."""
    back = pd.read_csv(path, low_memory=False)
    same_counts = back[class_column].value_counts().sort_index().equals(part[class_column].value_counts().sort_index())
    return {"file": Path(path).name, "rows": len(back), "columns": back.shape[1],
            "size_mb": round(Path(path).stat().st_size / 1e6, 2),
            "same_shape": back.shape == part.shape, "same_columns": list(back.columns) == list(part.columns),
            "same_class_counts": bool(same_counts)}


def constant_columns(train: pd.DataFrame, exclude: list[str]) -> list[str]:
    """Columns with one value only in the training part. They carry no information."""
    return [c for c in train.columns if c not in exclude and train[c].nunique(dropna=False) <= 1]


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
