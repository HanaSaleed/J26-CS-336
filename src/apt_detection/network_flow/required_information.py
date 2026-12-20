"""Which information does APT detection need from network traffic, and which columns of a dataset give it?

Used by notebook 03 (one per dataset), before any cleaning. Notebooks stay thin: they call these functions.
The list of information needs is in configs/network_flow/required_information.json (shared by all datasets).
Each dataset config holds an "information_map": need id -> the columns that give that information.
"""
from __future__ import annotations

import json
import re

import numpy as np
import pandas as pd

from .preprocessing import REPO_ROOT, screen_single_columns

_MISSING_TEXT = {"", "-", "?", "nan", "NaN", "none", "None"}


def load_requirements() -> dict:
    """Read configs/network_flow/required_information.json (the same list for every dataset)."""
    with open(REPO_ROOT / "configs" / "network_flow" / "required_information.json", encoding="utf-8") as f:
        return json.load(f)


def requirements_table(req: dict) -> pd.DataFrame:
    """The information needs as a table: what is needed, what APT behaviour it shows, where the need comes from."""
    t = pd.DataFrame(req["needs"])
    t["needs_records_over_time"] = t["needs_records_over_time"].map({True: "yes", False: "no"})
    return t[["id", "need", "apt_behaviour", "apt_stage", "basis", "needs_records_over_time"]]


def coverage_matrix(req: dict, information_map: dict, columns_in_file: list[str], constant: list[str] | None = None) -> pd.DataFrame:
    """For every information need: which columns of this dataset give it?

    information_map: need id -> {"columns": [...], "derived_from": [...], "note": "..."}.
    status:
      covered   at least one column of the file gives the information directly
      derived   no column gives it directly, but it can be calculated from other columns (for example bytes / packets)
      gap       this dataset cannot give it (the note says why)
    A column that is not in the file is reported and does not count.
    """
    constant = set(constant or [])
    rows = []
    for n in req["needs"]:
        spec = information_map.get(n["id"], {})
        cols = spec.get("columns", [])
        present = [c for c in cols if c in columns_in_file]
        usable = [c for c in present if c not in constant]
        base = [c for c in spec.get("derived_from", []) if c in columns_in_file]
        if usable:
            status = "covered"
        elif base:
            status = "derived"
        else:
            status = "gap"
        rows.append({"id": n["id"], "need": n["need"], "status": status,
                     "columns": ", ".join(usable), "derived_from": ", ".join(base) if status == "derived" else "",
                     "columns_not_in_file": ", ".join(c for c in cols if c not in columns_in_file),
                     "note": spec.get("note", "")})
    return pd.DataFrame(rows)


def made_up_name_warning(column: str, patterns: dict[str, str]) -> str:
    """A reason when the NAME of a column says that its value is made up by a host or by the capture tool, else empty."""
    for pat, why in patterns.items():
        if re.search(pat, column, flags=re.IGNORECASE):
            return why
    return ""


def spelling_check(df: pd.DataFrame, class_column: str, normal_value: str, columns: list[str] | None = None,
                   split_points: float = 50.0, report_points: float = 10.0) -> pd.DataFrame:
    """Is the same value written in different ways, and does the spelling follow the class?

    Example from Edge-IIoTset: an empty text field is `0` in Normal rows and `0.0` in attack rows.
    For each text column, spellings that mean the same number are grouped (0 and 0.0, 5 and 5.0). Then the share of
    every spelling is measured inside Normal rows and inside attack rows. A spelling is listed when the two shares
    differ by `report_points` percentage points or more. `follows_class` is True when they differ by `split_points`
    points or more, or when the spelling never appears in one of the two classes.
    """
    is_normal = (df[class_column] == normal_value).to_numpy()
    cols = columns or [c for c in df.columns if c != class_column and not pd.api.types.is_numeric_dtype(df[c])]
    parts = []
    for c in cols:
        s = df[c].astype("string").str.strip()
        number = pd.to_numeric(s, errors="coerce")
        ok = number.notna().to_numpy()
        if not ok.any():
            continue
        d = pd.DataFrame({"number": number[ok].round(9).to_numpy(), "spelling": s[ok].to_numpy(), "normal": is_normal[ok]})
        cnt = d.groupby(["number", "spelling", "normal"]).size().unstack("normal", fill_value=0)
        for col in (True, False):
            if col not in cnt.columns:
                cnt[col] = 0
        cnt = cnt.rename(columns={True: "normal_rows", False: "attack_rows"})[["normal_rows", "attack_rows"]]
        many = cnt.groupby(level="number").size() > 1           # numbers written in at least two ways
        cnt = cnt[cnt.index.get_level_values("number").isin(many[many].index)]
        if cnt.empty:
            continue
        tot = cnt.groupby(level="number").transform("sum")
        cnt["normal_percent"] = (cnt["normal_rows"] / tot["normal_rows"].where(tot["normal_rows"] > 0) * 100).fillna(0).round(1)
        cnt["attack_percent"] = (cnt["attack_rows"] / tot["attack_rows"].where(tot["attack_rows"] > 0) * 100).fillna(0).round(1)
        gap = (cnt["normal_percent"] - cnt["attack_percent"]).abs()
        cnt = cnt[gap >= report_points].reset_index()
        cnt.insert(0, "column", c)
        # follows the class: the two shares are far apart, or the spelling never appears in one of the two classes
        cnt["follows_class"] = ((cnt["normal_percent"] - cnt["attack_percent"]).abs() >= split_points) | \
                               (cnt[["normal_percent", "attack_percent"]].min(axis=1) == 0)
        parts.append(cnt)
    cols_out = ["column", "number", "spelling", "normal_rows", "attack_rows", "normal_percent", "attack_percent", "follows_class"]
    return pd.concat(parts, ignore_index=True)[cols_out] if parts else pd.DataFrame(columns=cols_out)


def column_evidence(df: pd.DataFrame, columns: list[str], patterns: dict[str, str]) -> pd.DataFrame:
    """Facts about every column of the raw file: type, distinct values, gaps, the most common value and a name warning."""
    rows = []
    n = len(df)
    for c in columns:
        s = df[c]
        text = s.astype("string").str.strip()
        miss = s.isna() | text.isin(_MISSING_TEXT)
        top = text.value_counts(dropna=True)
        rows.append({"column": c, "type": "number" if pd.api.types.is_numeric_dtype(s) else "text",
                     "distinct_values": int(s.nunique(dropna=True)),
                     "missing_percent": round(float(miss.mean() * 100), 2),
                     "most_common_value": str(top.index[0])[:30] if len(top) else "",
                     "most_common_percent": round(float(top.iloc[0] / n * 100), 1) if len(top) else 0.0,
                     "constant": bool(s.nunique(dropna=True) <= 1),
                     "name_warning": made_up_name_warning(c, patterns)})
    return pd.DataFrame(rows)


def quick_screen(df: pd.DataFrame, class_column: str, normal_value: str, skip: list[str], seed: int = 42,
                 test_share: float = 0.3) -> tuple[pd.DataFrame, float]:
    """One-column screening on the RAW file with a throw-away random split (70 / 30).

    This is only a look at the data, to find columns that give the answer alone. It is NOT the train / test / validate
    split of notebook 04, and no model is built from it.
    """
    rng = np.random.default_rng(seed)
    is_test = np.zeros(len(df), dtype=bool)
    for _, idx in df.groupby(class_column, sort=False).indices.items():
        pick = rng.choice(idx, size=int(round(len(idx) * test_share)), replace=False)
        is_test[pick] = True
    return screen_single_columns(df[~is_test], df[is_test], class_column, normal_value=normal_value, skip=skip)


def column_decisions(relevance: pd.DataFrame, evidence: pd.DataFrame, spelling: pd.DataFrame,
                     screening: pd.DataFrame, limit_percent: float, near_constant_percent: float = 99.0) -> pd.DataFrame:
    """One row for every column: the decision and the evidence behind it, with a short warning text.

    The decision (keep / drop / label) comes from the config, which I write by reading the evidence.
    This function puts the evidence next to it, so that a kept column with a warning is easy to see.
    """
    out = relevance.merge(evidence, on="column", how="left")
    out = out.merge(screening[["column", "alone_accuracy_percent"]], on="column", how="left")
    out["name_warning"] = out["name_warning"].fillna("")
    out["constant"] = out["constant"].fillna(False).astype(bool)
    bad_spelling = set(spelling.loc[spelling["follows_class"], "column"]) if len(spelling) else set()
    warnings = []
    for _, r in out.iterrows():
        w = []
        if r["name_warning"]:
            w.append("name: " + r["name_warning"])
        if r["column"] in bad_spelling:
            w.append("the spelling of the same value follows the class")
        if pd.notna(r["alone_accuracy_percent"]) and r["alone_accuracy_percent"] >= limit_percent:
            w.append(f"one column alone gives {r['alone_accuracy_percent']}%")
        if bool(r["constant"]):
            w.append("constant")
        elif pd.notna(r["most_common_percent"]) and r["most_common_percent"] >= near_constant_percent:
            w.append(f"almost constant ({r['most_common_percent']}% hold one value)")
        warnings.append("; ".join(w))
    out["warning"] = warnings
    return out
