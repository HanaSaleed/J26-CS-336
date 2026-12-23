import pytest

pd = pytest.importorskip("pandas")
np = pytest.importorskip("numpy")

from apt_detection.network_flow import preprocessing as pre

CFG = {
    "drop_candidates": ["ip.dst_host", "frame.time"],
    "review_columns": ["dns.qry.name"],
    "proposal_features": {
        "inter-arrival time": {"columns": ["frame.time"]},
        "packet sizes": {"columns": ["tcp.len", "mqtt.len"]},
        "ports": {"columns": ["tcp.dstport"]},
        "protocol": {"columns": ["mbtcp.unit_id"]},
        "modbus": {"columns": ["mbtcp.len"]},
    },
}


def _df():
    return pd.DataFrame({
        "frame.time": ["a", "b", "c", "a"], "ip.dst_host": list("wxyw"),
        "tcp.len": [1.0, np.inf, 3.0, 1.0], "tcp.dstport": [1, 2, 3, 1],
        "mbtcp.len": [5, 5, 5, 5], "Attack_label": [0, 1, 1, 0], "Attack_type": ["Normal", "X", "X", "Normal"],
    })


def test_class_counts_sum_to_100():
    out = pre.class_counts(_df(), "Attack_type")
    assert out["count"].sum() == 4 and abs(out["percent"].sum() - 100) < 0.1


def test_data_quality_counts():
    q = pre.data_quality(_df(), ["Attack_label", "Attack_type"])
    assert q["duplicate_rows"] == 1 and q["infinite_values"] == 1 and q["missing_values"] == 0


def test_feature_availability_statuses():
    out = pre.feature_availability(_df(), CFG).set_index("proposal_feature")["status"]
    assert out["inter-arrival time"] == "blocked by drop"
    assert out["packet sizes"] == "partly available"
    assert out["ports"] == "available"
    assert out["protocol"] == "missing"
    assert out["modbus"] == "constant"


def test_drop_candidates_present_flags_missing_column():
    out = pre.drop_candidates_present(_df(), CFG).set_index("column")
    assert out.loc["frame.time", "in_file"] and not out.loc["dns.qry.name", "in_file"]


# ---------------------------------------------------------------- identifier checks
def _flows():
    return pd.DataFrame({
        "Timestamp": ["1578540956", "1578540960", "1578541100", "nan", "1578541101", "1578541102"],
        "Scr_IP": ["10.0.0.1", "10.0.0.1", "10.0.0.2", "10.0.0.2", "fe80::1:2", "0"],
        "Des_IP": ["10.0.1.1", "10.0.1.2", "10.0.1.1", "10.0.1.1", "10.0.1.1", "10.0.1.3"],
        "label": [0, 1, 1, 0, 1, 1],
        "type": ["Normal", "DDoS", "DDoS", "Normal", "DDoS", "DDoS"],
    })


FLOW_CFG = {
    "identifier_columns": {"time": "Timestamp", "src_ip": "Scr_IP", "dst_ip": "Des_IP"},
    "label_column": "label", "attack_type_column": "type", "allow_ipv6": True,
}


def test_identifier_report_reads_epoch_time_and_ipv6():
    r = pre.identifier_report(_flows(), FLOW_CFG).set_index("role")
    assert r.loc["time", "usable_rows"] == 5 and r.loc["time", "placeholder_rows"] == 1
    assert r.loc["src_ip", "usable_rows"] == 5 and r.loc["src_ip", "placeholder_rows"] == 1


def test_ip_exclusivity_finds_shortcut_address():
    out = pre.ip_exclusivity_by_class(_flows(), "Scr_IP", "type", ipv6=True)
    # 10.0.0.1 and 10.0.0.2 each appear in two classes; only fe80::1:2 (one DDoS row) is exclusive
    assert out.loc["DDoS", "exclusive_rows"] == 1 and out.loc["Normal", "exclusive_rows"] == 0
    summary = pre.ip_exclusivity_summary(_flows(), FLOW_CFG)
    assert set(summary["ip_column"]) == {"Scr_IP", "Des_IP"}


def test_window_stats_groups_records_by_source_and_time():
    out = pre.window_stats(_flows(), FLOW_CFG, seconds=60)
    assert out["rows_used"] == 4 and out["groups"] >= 2


# ---------------------------------------------------------------- cleaning and split
def _packets(n_per_class=50):
    rows = []
    for cls in ("Normal", "DDoS", "MITM"):
        for i in range(n_per_class):
            rows.append({"a": i, "b": i % 7, "const": 1, "port": str(1000 + i), "Attack_label": int(cls != "Normal"), "Attack_type": cls})
    return pd.DataFrame(rows)


def test_remove_duplicates_counts_loss_per_class():
    df = pd.concat([_packets(), _packets().head(10)], ignore_index=True)
    clean, table = pre.remove_duplicates(df, "Attack_type")
    assert len(clean) == 150 and table.loc["Normal", "removed"] == 10


def test_feature_conflicts_finds_same_features_with_two_types():
    df = pd.DataFrame({"a": [1, 1, 2], "Attack_label": [0, 1, 0], "Attack_type": ["Normal", "X", "Normal"]})
    assert pre.feature_conflicts(df, ["Attack_label", "Attack_type"], "Attack_type") == 2


def test_stratified_split_keeps_shares_and_never_copies_rows():
    df = _packets(100)
    parts = pre.stratified_split(df, "Attack_type", {"train": 0.6, "test": 0.2, "validate": 0.2}, seed=1)
    assert [len(p) for p in parts.values()] == [180, 60, 60]
    for p in parts.values():
        assert p["Attack_type"].value_counts(normalize=True).round(3).eq(round(1 / 3, 3)).all()
    again = pre.stratified_split(df, "Attack_type", {"train": 0.6, "test": 0.2, "validate": 0.2}, seed=1)
    assert parts["train"].equals(again["train"])          # the same seed gives the same split
    assert pd.concat(parts.values()).duplicated().sum() == 0


def test_constant_columns_and_numeric_conversion():
    df = _packets()
    assert pre.constant_columns(df, ["Attack_label", "Attack_type"]) == ["const"]
    df.loc[0, "port"] = "0x1f"
    out, table = pre.to_numeric_columns(df, ["port"])
    assert out["port"].isna().sum() == 1 and table.loc[0, "new_missing"] == 1


def test_split_composition_and_saved_csv_round_trip(tmp_path):
    df = _packets(100)
    parts = pre.stratified_split(df, "Attack_type", {"train": 0.6, "test": 0.2, "validate": 0.2}, seed=2)
    comp = pre.split_composition(parts, "Attack_type")
    assert comp.loc["ALL normal", "max_difference"] < 0.5 and comp.loc["DDoS", "max_difference"] < 0.5
    path = tmp_path / "train.csv"
    parts["train"].to_csv(path, index=False)
    out = pre.check_saved_csv(path, parts["train"], "Attack_type")
    assert out["same_shape"] and out["same_columns"] and out["same_class_counts"]


def test_remove_invalid_rows_counts_loss_per_class():
    df = pd.DataFrame({"Protocol": ["tcp", "?", "?", "udp", "tcp"], "class1": ["Normal", "Evil", "Evil", "Evil", "Normal"]})
    clean, table = pre.remove_invalid_rows(df, "Protocol", ["?"], "class1")
    assert len(clean) == 3 and "?" not in set(clean["Protocol"])
    assert table.loc["Evil", "removed"] == 2 and table.loc["Evil", "removed_percent"] == pytest.approx(66.67)
    assert "Normal" not in table.index


def test_to_flag_columns_reads_text_and_bool_and_counts_the_rest():
    df = pd.DataFrame({"a": ["TRUE", "FALSE", "TRUE", "FALSE"], "b": [True, False, False, False], "c": ["TRUE", "?", "FALSE", "TRUE"]})
    out, table = pre.to_flag_columns(df, ["a", "b", "c"])
    assert out["a"].tolist() == [1, 0, 1, 0] and out["b"].tolist() == [1, 0, 0, 0]
    assert out["c"].isna().sum() == 1
    assert table.set_index("column").loc["c", "not_a_flag"] == 1
    assert table.set_index("column").loc["a", "ones_percent"] == 50.0


def test_missing_by_class_lists_only_columns_with_gaps():
    df = pd.DataFrame({"x": [1.0, np.nan, np.nan, 4.0], "y": [1, 2, 3, 4], "t": ["A", "A", "B", "B"]})
    table = pre.missing_by_class(df, "t")
    assert list(table.columns) == ["x"]
    assert table.loc["A", "x"] == 50.0 and table.loc["B", "x"] == 50.0 and table.loc["ALL rows", "x"] == 50.0


def test_column_relevance_marks_every_column_and_flags_unreviewed():
    table = pre.column_relevance(["a", "b", "c", "y"], keep={"flags": ["a"]}, drop={"checksum": ["b"]}, labels=["y"])
    got = table.set_index("column")
    assert got.loc["a", "decision"] == "keep" and got.loc["a", "group_or_reason"] == "flags"
    assert got.loc["b", "decision"] == "drop" and got.loc["y", "decision"] == "label"
    assert got.loc["c", "decision"] == "not reviewed"
    with pytest.raises(ValueError):
        pre.column_relevance(["a"], keep={"g": ["a"]}, drop={"r": ["a"]}, labels=[])


def test_normalise_placeholders_makes_zero_spellings_equal():
    df = pd.DataFrame({"m": ["0", "0.0", "GET", "0", None], "n": [1, 2, 3, 4, 5]})
    out, table = pre.normalise_placeholders(df, ["m"], ["0", "0.0"], "none")
    assert out["m"].tolist() == ["none", "none", "GET", "none", "none"]
    assert table.loc[0, "rows_changed"] == 4 and table.loc[0, "spellings"] == "0, 0.0"


def test_screen_single_columns_finds_a_column_that_gives_the_answer():
    n = 400
    y = np.array(["Normal", "Attack"] * (n // 2))
    shortcut = np.where(y == "Normal", "0", "0.0")
    noise = np.random.default_rng(1).integers(0, 50, n)
    train = pd.DataFrame({"t": y, "spelling": shortcut, "noise": noise})
    test = train.copy()
    table, baseline = pre.screen_single_columns(train, test, "t", "Normal")
    assert table.iloc[0]["column"] == "spelling" and table.iloc[0]["alone_accuracy_percent"] == 100.0
    assert baseline == 50.0 and table.set_index("column").loc["noise", "alone_accuracy_percent"] < 90


def test_placeholder_by_class_counts_the_placeholder_share_per_class():
    df = pd.DataFrame({"service": ["-", "-", "dns", "http", "-", "dns"], "type": ["a", "a", "a", "b", "b", "b"]})
    t = pre.placeholder_by_class(df, ["service", "missing_column"], "-", "type")
    assert list(t.columns) == ["service"]
    assert t.loc["a", "service"] == 66.7 and t.loc["b", "service"] == 33.3 and t.loc["ALL rows", "service"] == 50.0
