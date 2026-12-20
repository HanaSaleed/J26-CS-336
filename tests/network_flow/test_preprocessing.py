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
