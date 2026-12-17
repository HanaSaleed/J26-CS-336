import json
import numpy as np
import pandas as pd


def branch_a_minutes(proc):
    """Branch A per-process outputs -> per-minute summary.
    proc: t_start (s), score, alert, novel (frozen detector outputs)."""
    m = proc.assign(minute=(proc["t_start"] // 60) * 60)
    g = m.groupby("minute")
    return pd.DataFrame({
        "a_max_score": g["score"].max(),
        "a_alert": g["alert"].any(),
        "a_novel": g["novel"].any(),
        "a_processes": g.size(),
    })


def branch_b_minutes(feat, ctx, score):
    """Branch B per-minute outputs, computed from the PAST of the same day only:
    share of unusual minutes so far today, and the triage rank/percentile so far today."""
    day = pd.to_datetime(feat.index, unit="s").normalize()
    unusual = pd.Series(np.isin(ctx["deviation_level"], ["elevated", "high"]).astype(float), index=feat.index)
    s = pd.Series(score, index=feat.index)
    share = unusual.groupby(day).transform(lambda x: x.expanding().mean())
    rank = s.groupby(day).transform(lambda x: x.expanding().apply(lambda w: (w >= w[-1]).sum(), raw=True))
    pct = s.groupby(day).transform(lambda x: x.expanding().apply(lambda w: (w <= w[-1]).mean(), raw=True))
    out = ctx.copy()
    out["b_score"] = s
    out["share_unusual_today"] = share
    out["rank_today_so_far"] = rank.astype(int)
    out["percentile_today_so_far"] = pct
    return out


def build_record(window_start, device_id, a, b, expected_unusual_share, provenance,
                 watch_threshold=0.10, review_percentile=0.99):
    """One component record per 60 s window.
    Branch A sets the verdict (detection). Branch B sets the device watch state and contributes
    to priority (attention), never to the verdict."""
    if a is not None and bool(a["a_alert"]):
        level = "alert"
    elif a is not None and bool(a["a_novel"]):
        level = "elevated"
    else:
        level = "normal"

    watch = float(b["share_unusual_today"]) > watch_threshold
    top_today = float(b["percentile_today_so_far"]) >= review_percentile
    if level == "alert":
        priority = "critical" if watch else "high"
    elif level == "elevated":
        priority = "high" if watch else "medium"
    else:
        priority = "review" if (watch and top_today) else "low"

    return {
        "window_start": window_start,
        "device_id": device_id,
        "verdict": {
            "level": level,
            "source": "behaviour (Branch A)",
            "max_process_score": None if a is None else round(float(a["a_max_score"]), 4),
            "processes_in_window": 0 if a is None else int(a["a_processes"]),
            "novel": False if a is None else bool(a["a_novel"]),
            "tactic": "not predicted (binary detector)",
        },
        "priority": {
            "level": priority,
            "device_on_watch": watch,
            "basis": "verdict from Branch A; watch state and review suggestion from Branch B",
        },
        "resource_context": {
            "cpu_max_cores": round(float(b["cpu_max_cores"]), 3),
            "new_process_share": round(float(b["new_process_share"]), 3),
            "server_process_share": round(float(b["server_process_share"]), 3),
            "disk_write_kb_max": round(float(b["disk_write_kb_max"]), 1),
            "top_deviations": list(b["top_deviations"]),
            "n_unusual_features": int(b["n_unusual_features"]),
            "deviation_level": str(b["deviation_level"]),
            "reliability": "descriptive: resource state, not evidence of attack",
        },
        "day_context": {
            "share_unusual_today": round(float(b["share_unusual_today"]), 3),
            "expected_on_normal_days": expected_unusual_share,
            "watch_threshold": watch_threshold,
            "note": "exploratory day-level indicator",
        },
        "triage": {
            "resource_score": round(float(b["b_score"]), 4),
            "rank_today_so_far": int(b["rank_today_so_far"]),
            "percentile_today_so_far": round(float(b["percentile_today_so_far"]), 3),
        },
        "provenance": provenance,
    }