import pytest

pd = pytest.importorskip("pandas")
np = pytest.importorskip("numpy")

from apt_detection.network_flow import features as ft


def _df(n=400, seed=0):
    rng = np.random.default_rng(seed)
    d = pd.DataFrame({"bytes": rng.integers(1, 1000, n).astype(float), "pkts": rng.integers(0, 10, n).astype(float),
                      "other": rng.random(n), "proto": rng.choice(["tcp", "udp", "rare"], n, p=[.6, .39, .01])})
    gap = rng.random(n) < 0.2
    d.loc[gap, ["bytes", "pkts"]] = np.nan          # missing in the same rows
    d.loc[rng.random(n) < 0.1, "other"] = np.nan   # a second pattern
    return d


def test_split_label_makes_binary_label_and_type():
    d = pd.DataFrame({"f": [1, 2, 3], "cls": ["Attack", "Normal", "Attack"], "typ": ["RDOS", "Normal", "C&C"]})
    X, y = ft.split_label(d, "cls", "typ", "Normal")
    assert list(X.columns) == ["f"] and y["label"].tolist() == [1, 0, 1] and y["attack_type"].tolist() == ["RDOS", "Normal", "C&C"]


def test_missing_flag_groups_join_columns_missing_in_the_same_rows():
    d = _df()
    g = ft.missing_flag_groups(d, 1.0)
    assert len(g) == 2
    assert any(set(r.split(", ")) == {"bytes", "pkts"} for r in g["columns"])
    out = ft.add_missing_flags(d, g)
    flag = g.loc[g["columns"].str.contains("bytes"), "flag"].iloc[0]
    assert out[flag].equals(d["bytes"].isna().astype(int))


def test_ratio_features_give_nan_for_zero_packets():
    d = pd.DataFrame({"b": [100.0, 50.0, np.nan], "p": [10.0, 0.0, 5.0]})
    out = ft.add_ratio_features(d, {"size": {"bytes": ["b"], "packets": ["p"]}})
    assert out["size"].iloc[0] == 10.0 and np.isnan(out["size"].iloc[1]) and np.isnan(out["size"].iloc[2])


def test_fill_uses_train_median_and_removes_infinite():
    tr = pd.DataFrame({"a": [1.0, 3.0, np.nan, 100.0]})
    te = pd.DataFrame({"a": [np.nan, np.inf]})
    v = ft.fit_fill_values(tr, ["a"])
    assert v["a"] == 3.0
    assert ft.apply_fill(te, v)["a"].tolist() == [3.0, 3.0]


def test_one_hot_groups_rare_and_unseen_values_into_other():
    tr = pd.DataFrame({"proto": ["tcp"] * 600 + ["udp"] * 399 + ["rare"]})
    cats = ft.fit_one_hot(tr, ["proto"], rare_percent=1.0)
    assert cats == {"proto": ["tcp", "udp"]}
    out = ft.apply_one_hot(pd.DataFrame({"proto": ["tcp", "rare", "new"]}), cats)
    assert out["proto=other"].tolist() == [0, 1, 1] and out["proto=tcp"].tolist() == [1, 0, 0] and "proto" not in out


def test_smote_adds_only_normal_rows_up_to_the_target():
    pytest.importorskip("imblearn")
    rng = np.random.default_rng(1)
    n_norm, n_att = 120, 300
    X = pd.DataFrame({"a": rng.normal(size=n_norm + n_att), "flag": rng.integers(0, 2, n_norm + n_att)})
    t = pd.Series(["Normal"] * n_norm + ["Attack"] * n_att, name="t")
    new, ty = ft.smote_balance(X, t, "Normal", ["flag"], target_share=0.5, k=5, seed=1)
    assert len(new) == n_att - n_norm and set(ty) == {"Normal"}
    assert set(new["flag"].unique()) <= {0, 1}
    assert new["a"].between(X["a"].min(), X["a"].max()).all()
    again, _ = ft.smote_balance(X.iloc[:0 + 100], t.iloc[:100], "Normal", ["flag"])      # already balanced or Normal-only: nothing to add
    assert len(again) == 0


def test_feature_importance_finds_the_informative_column():
    pytest.importorskip("sklearn")
    rng = np.random.default_rng(2)
    X = pd.DataFrame({"signal": rng.random(500), "noise": rng.random(500)})
    y = (X["signal"] > 0.5).astype(int)
    t = ft.feature_importance(X, y, sample=500, trees=30, seed=1)
    assert t.iloc[0]["feature"] == "signal" and t["cumulative_percent"].iloc[-1] == 100.0


def test_derived_totals_rates_and_shares_use_earlier_columns():
    d = pd.DataFrame({"a": [10, 0, 5], "b": [30, 0, 5], "t": [2.0, 0.0, 5.0]})
    spec = {"total": {"sum": ["a", "b"]},
            "rate": {"numerator": ["total"], "denominator": ["t"]},
            "share_a": {"numerator": ["a"], "denominator": ["total"]}}
    out = ft.add_ratio_features(d, spec)
    assert out["total"].tolist() == [40, 0, 10]
    assert out["rate"].iloc[0] == 20.0 and out["rate"].iloc[2] == 2.0 and np.isnan(out["rate"].iloc[1])
    assert out["share_a"].iloc[0] == 0.25 and np.isnan(out["share_a"].iloc[1])


def test_feature_need_reads_the_need_of_a_derived_column():
    spec = {"rate": {"numerator": ["a"], "denominator": ["b"], "need": "rate"}, "size": {"bytes": ["a"], "packets": ["b"]}}
    flags = pd.DataFrame(columns=["flag", "columns", "missing_percent"])
    assert ft.feature_need("rate", {}, spec, flags) == "rate (calculated)"
    assert ft.feature_need("size", {}, spec, flags) == "packet_size (calculated)"
