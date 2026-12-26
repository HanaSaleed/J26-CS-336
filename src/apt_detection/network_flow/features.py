"""Features and encoding for the network-flow models (notebook 05, one per dataset).

Everything that is learned from data (the fill values, the categories, the groups of missing values, the compact feature
set, the SMOTE neighbours) is learned from the `train` part ONLY and then applied unchanged to `test` and `validate`.
"""
from __future__ import annotations

import numpy as np
import pandas as pd


def load_parts(directory, names=("train", "test", "validate")) -> dict[str, pd.DataFrame]:
    """Read train.csv, test.csv and validate.csv written by notebook 04."""
    return {n: pd.read_csv(f"{directory}/{n}.csv", low_memory=False) for n in names}


def split_label(df: pd.DataFrame, label_column: str, type_column: str, normal_value: str,
                label_out: str = "label", type_out: str = "attack_type") -> tuple[pd.DataFrame, pd.DataFrame]:
    """Features on one side, labels on the other. label = 0 for Normal and 1 for any attack, attack_type = the type name."""
    y = pd.DataFrame({label_out: (df[type_column] != normal_value).astype(int), type_out: df[type_column].astype(str)}, index=df.index)
    X = df.drop(columns=[c for c in (label_column, type_column) if c in df.columns])
    return X, y


# ---------------------------------------------------------------- missing values
def missing_flag_groups(train: pd.DataFrame, min_percent: float = 1.0) -> pd.DataFrame:
    """Which columns are missing in the SAME rows? One "was missing" flag is enough for each such group.

    Columns that are missing in at least `min_percent` of the train rows are grouped by their pattern of missing rows.
    Returns one row per group: flag name, the columns it stands for and the share of rows missing.
    """
    miss = train.isna()
    cols = [c for c in train.columns if miss[c].mean() * 100 >= min_percent]
    groups: dict[bytes, list[str]] = {}
    for c in cols:
        groups.setdefault(np.packbits(miss[c].to_numpy()).tobytes(), []).append(c)
    rows = [{"flag": f"was_missing_{g[0]}", "columns": ", ".join(g), "missing_percent": round(float(miss[g[0]].mean() * 100), 2)}
            for g in groups.values()]
    return pd.DataFrame(rows, columns=["flag", "columns", "missing_percent"])


def add_missing_flags(df: pd.DataFrame, groups: pd.DataFrame) -> pd.DataFrame:
    """Add one 0/1 column for every group: 1 where the first column of the group is missing."""
    out = df.copy()
    for _, g in groups.iterrows():
        out[g["flag"]] = out[g["columns"].split(", ")[0]].isna().astype(int)
    return out


# ---------------------------------------------------------------- derived features
def add_ratio_features(df: pd.DataFrame, spec: dict[str, dict]) -> pd.DataFrame:
    """Add calculated columns, in the order of `spec`. A later column can use an earlier one.

    Three kinds of entry:
    - `{"bytes": [...], "packets": [...]}`: sum of the bytes columns divided by sum of the packets columns (mean size);
    - `{"numerator": [...], "denominator": [...]}`: sum of the first list divided by sum of the second (a rate or a share);
    - `{"sum": [...]}`: the sum of the columns (a total).
    A division by 0, or a missing value, gives NaN (it is filled later with the train median).
    """
    out = df.copy()
    for name, s in spec.items():
        if "sum" in s:
            out[name] = out[s["sum"]].sum(axis=1, min_count=len(s["sum"]))
            continue
        top = s["numerator"] if "numerator" in s else s["bytes"]
        bottom = s["denominator"] if "denominator" in s else s["packets"]
        num = out[top].sum(axis=1, min_count=len(top))
        den = out[bottom].sum(axis=1, min_count=len(bottom))
        out[name] = (num / den.where(den > 0)).replace([np.inf, -np.inf], np.nan)
    return out


# ---------------------------------------------------------------- filling gaps
def fit_fill_values(train: pd.DataFrame, columns: list[str]) -> pd.Series:
    """Median of every column, from the train part only (infinite values are ignored)."""
    return train[columns].replace([np.inf, -np.inf], np.nan).median()


def apply_fill(df: pd.DataFrame, values: pd.Series) -> pd.DataFrame:
    out = df.copy()
    cols = list(values.index)
    out[cols] = out[cols].replace([np.inf, -np.inf], np.nan).fillna(values)
    return out


# ---------------------------------------------------------------- text columns
def fit_one_hot(train: pd.DataFrame, columns: list[str], rare_percent: float = 0.1) -> dict[str, list[str]]:
    """Categories to keep for every text column: values that cover at least `rare_percent` of train rows.
    All other values (and values never seen in train) go to the group `other`."""
    cats = {}
    for c in columns:
        share = train[c].astype(str).value_counts(normalize=True) * 100
        cats[c] = sorted(share[share >= rare_percent].index.tolist())
    return cats


def apply_one_hot(df: pd.DataFrame, categories: dict[str, list[str]]) -> pd.DataFrame:
    """Replace each text column by 0/1 columns named `column=value`, plus `column=other`."""
    out = df.drop(columns=list(categories))
    new = {}
    for c, cats in categories.items():
        s = df[c].astype(str)
        for v in cats:
            new[f"{c}={v}"] = (s == v).astype(int)
        new[f"{c}=other"] = (~s.isin(cats)).astype(int)
    new = pd.DataFrame(new, index=df.index)
    # a category that has no rows in train is never created, so `other` can be empty: that is fine
    return pd.concat([out, new], axis=1)


# ---------------------------------------------------------------- compact feature set
def feature_importance(X: pd.DataFrame, y: pd.Series, sample: int = 100000, trees: int = 100, seed: int = 42) -> pd.DataFrame:
    """Importance of every feature in a Random Forest fitted on (a sample of) train. Largest first."""
    from sklearn.ensemble import RandomForestClassifier

    if len(X) > sample:
        idx = X.sample(sample, random_state=seed).index
        X, y = X.loc[idx], y.loc[idx]
    rf = RandomForestClassifier(n_estimators=trees, min_samples_leaf=2, n_jobs=-1, random_state=seed)
    rf.fit(X, y)
    t = pd.DataFrame({"feature": X.columns, "importance": rf.feature_importances_})
    t = t.sort_values("importance", ascending=False).reset_index(drop=True)
    t["cumulative_percent"] = (t["importance"].cumsum() / t["importance"].sum() * 100).round(1)
    t["importance"] = t["importance"].round(5)
    return t


# ---------------------------------------------------------------- balancing (train only)
def smote_balance(X: pd.DataFrame, y_type: pd.Series, normal_value: str, binary_columns: list[str],
                  target_share: float = 0.5, k: int = 5, seed: int = 42) -> tuple[pd.DataFrame, pd.Series]:
    """Add synthetic Normal rows to the train part until Normal is `target_share`. No attack row is removed.

    The neighbours are searched on standardised features, because bytes are far larger than flags and would otherwise
    decide alone. The synthetic rows are written back in the original units, and the 0/1 columns are rounded to 0 or 1.
    Returns only the NEW rows and their attack type (always `normal_value`).
    """
    from imblearn.over_sampling import SMOTE
    from sklearn.preprocessing import StandardScaler

    is_normal = (y_type == normal_value).to_numpy()
    n_norm, n_att = int(is_normal.sum()), int((~is_normal).sum())
    need = int(round(target_share / (1 - target_share) * n_att)) - n_norm
    if need <= 0:
        return X.iloc[0:0].copy(), y_type.iloc[0:0].copy()
    scaler = StandardScaler().fit(X)
    Xs = scaler.transform(X)
    y = is_normal.astype(int)
    sm = SMOTE(sampling_strategy={1: n_norm + need}, k_neighbors=k, random_state=seed)
    Xr, _ = sm.fit_resample(Xs, y)
    new = pd.DataFrame(scaler.inverse_transform(Xr[len(X):]), columns=X.columns)
    for c in binary_columns:
        new[c] = (new[c] >= 0.5).astype(int)
    return new, pd.Series([normal_value] * len(new), name=y_type.name)


def feature_need(feature: str, information_map: dict, derived: dict, flag_groups: pd.DataFrame) -> str:
    """Which information need (notebook 03) does a final feature belong to? Flags and derived features are named as such."""
    if feature in derived:
        return derived[feature].get("need", "packet_size") + " (calculated)"
    if feature in set(flag_groups["flag"]):
        return "missing-value flag"
    base = feature.split("=")[0]
    return "; ".join(n for n, spec in information_map.items() if base in spec["columns"]) or "unknown"


# ---------------------------------------------------------------- the same steps for a new flow (edge gateway)
def prepare_features(raw: pd.DataFrame, recipe: dict, feature_set: str = "full") -> pd.DataFrame:
    """Prepare cleaned flow records exactly as notebook 05 did, using only what was learned from `train`
    (the recipe): "was missing" flags, mean packet sizes, median fill, one-hot columns, then the column order of the set.
    `raw` has the feature columns of notebook 04 (no labels)."""
    flags = pd.DataFrame(recipe["missing_flag_groups"], columns=["flag", "columns", "missing_percent"])
    df = add_missing_flags(raw, flags)
    df = add_ratio_features(df, recipe["derived"])
    fill = pd.Series(recipe["fill_values"], dtype=float)
    df = apply_fill(df, fill)
    df = apply_one_hot(df, recipe["one_hot_categories"])
    cols = recipe["full_features"] if feature_set == "full" else recipe["compact_features"]
    return df[cols]
