import pytest

pd = pytest.importorskip("pandas")
np = pytest.importorskip("numpy")

from apt_detection.network_flow import preprocessing as pre
from apt_detection.network_flow import required_information as ri

REQ = ri.load_requirements()


def test_requirements_list_has_basis_and_unique_ids():
    ids = [n["id"] for n in REQ["needs"]]
    assert len(ids) == len(set(ids)) >= 10
    assert all(n["basis"] and n["apt_behaviour"] for n in REQ["needs"])
    assert list(ri.requirements_table(REQ).columns)[:2] == ["id", "need"]


def test_coverage_matrix_covered_derived_gap_and_constant():
    info = {"flow_duration": {"columns": ["duration"]},
            "packet_size": {"columns": [], "derived_from": ["bytes", "pkts"]},
            "packet_byte_counts": {"columns": ["const_col", "missing_col"]},
            "rate": {"columns": []}}
    cov = ri.coverage_matrix(REQ, info, ["duration", "bytes", "pkts", "const_col"], constant=["const_col"]).set_index("id")
    assert cov.loc["flow_duration", "status"] == "covered"
    assert cov.loc["packet_size", "status"] == "derived"
    assert cov.loc["packet_byte_counts", "status"] == "gap"           # only a constant column and a column that is not in the file
    assert cov.loc["packet_byte_counts", "columns_not_in_file"] == "missing_col"
    assert cov.loc["rate", "status"] == "gap"
    assert cov.loc["periodicity", "status"] == "gap"                    # not in the map at all


def test_name_warning_finds_made_up_columns_but_not_flags():
    pats = REQ["made_up_name_patterns"]
    for name in ["tcp.checksum", "tcp.seq", "tcp.ack", "tcp.ack_raw", "udp.stream", "icmp.transmit_timestamp", "tcp.srcport", "Scr_port", "src_port"]:
        assert ri.made_up_name_warning(name, pats), name
    for name in ["tcp.flags.ack", "tcp.dstport", "src_bytes", "Des_port", "tcp.len"]:
        assert ri.made_up_name_warning(name, pats) == "", name


def test_spelling_check_finds_a_spelling_that_follows_the_class():
    df = pd.DataFrame({"empty": ["0"] * 6 + ["0.0"] * 6, "mixed": ["0", "0.0"] * 6,
                       "cls": ["Normal"] * 6 + ["Attack"] * 6})
    out = ri.spelling_check(df, "cls", "Normal")
    flagged = out[out["follows_class"]]
    assert set(flagged["column"]) == {"empty"}                           # the mixed column has the same shares in both classes
    assert set(out["column"]) == {"empty"}
    row = out[(out["spelling"] == "0")].iloc[0]
    assert row["normal_rows"] == 6 and row["attack_rows"] == 0


def test_spelling_check_ignores_words_and_numeric_columns():
    df = pd.DataFrame({"w": ["a", "b"] * 4, "n": [1.0, 2.0] * 4, "cls": ["Normal", "X"] * 4})
    assert ri.spelling_check(df, "cls", "Normal").empty


def test_column_evidence_reports_missing_constant_and_top_value():
    df = pd.DataFrame({"a": [1, 1, 1, 1], "b": ["-", "x", "y", "-"], "tcp.checksum": [1, 2, 3, 4]})
    ev = ri.column_evidence(df, list(df.columns), REQ["made_up_name_patterns"]).set_index("column")
    assert bool(ev.loc["a", "constant"]) and not bool(ev.loc["b", "constant"])
    assert ev.loc["b", "missing_percent"] == 50.0
    assert ev.loc["b", "most_common_value"] == "-" and ev.loc["a", "most_common_percent"] == 100.0
    assert ev.loc["tcp.checksum", "name_warning"].startswith("checksum")


def test_column_relevance_joins_needs_and_keep_from_map_skips_gaps():
    info = {"packet_size": {"columns": ["len"]}, "packet_byte_counts": {"columns": ["len", "bytes"]}, "rate": {"columns": []}}
    keep = pre.keep_from_map(info)
    assert "rate" not in keep
    rel = pre.column_relevance(["len", "bytes", "ip", "cls"], keep, {"identifier": ["ip"]}, ["cls"]).set_index("column")
    assert rel.loc["len", "group_or_reason"] == "packet_size; packet_byte_counts"
    assert rel.loc["bytes", "decision"] == "keep" and rel.loc["ip", "decision"] == "drop" and rel.loc["cls", "decision"] == "label"


def test_quick_screen_and_decisions_flag_a_shortcut_column():
    rng = np.random.default_rng(1)
    n = 600
    cls = np.where(rng.random(n) < 0.5, "Normal", "Attack")
    df = pd.DataFrame({"shortcut": np.where(cls == "Normal", "none", "x"), "noise": rng.integers(0, 5, n),
                       "const": 1, "tcp.checksum": rng.integers(0, 1000, n), "cls": cls, "lab": (cls != "Normal").astype(int)})
    scr, base = ri.quick_screen(df, "cls", "Normal", skip=["lab"])
    assert scr.iloc[0]["column"] == "shortcut" and scr.iloc[0]["alone_accuracy_percent"] == 100.0
    ev = ri.column_evidence(df, ["shortcut", "noise", "const", "tcp.checksum"], REQ["made_up_name_patterns"])
    rel = pre.column_relevance(list(df.columns), {"x": ["shortcut", "noise", "const"]}, {"checksum": ["tcp.checksum"]}, ["cls", "lab"])
    dec = ri.column_decisions(rel, ev, ri.spelling_check(df, "cls", "Normal"), scr, 95).set_index("column")
    assert "one column alone" in dec.loc["shortcut", "warning"]
    assert "constant" in dec.loc["const", "warning"]
    assert "checksum" in dec.loc["tcp.checksum", "warning"]
    assert dec.loc["noise", "warning"] == ""
