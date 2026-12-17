import numpy as np
import pandas as pd


def in_ranges(idx, ranges):
    """True for timestamps inside any [start, end) range given in UTC."""
    m = pd.Series(False, index=idx)
    for a, b in ranges:
        a, b = pd.Timestamp(a, tz="UTC").timestamp(), pd.Timestamp(b, tz="UTC").timestamp()
        m |= (idx >= a) & (idx < b)
    return m


def window_labels(tables, cfg):
    """1 = attack minute: combined attack share > 0, in a run of >= N such minutes."""
    W = cfg["window"]["size_s"]
    share = pd.concat({k: d.groupby((d["ts"] // W) * W)["label"].mean() for k, d in tables.items()}, axis=1)
    active = share.mean(axis=1) > 0
    run_len = active.groupby((active != active.shift()).cumsum()).transform("size")
    return (active & (run_len >= cfg["window"]["min_run_minutes"])).astype(int)


def process_features(p, cfg):
    W = cfg["window"]["size_s"]
    exclude, servers = set(cfg["window"]["exclude_programs"]), set(cfg["window"]["server_programs"])
    name = p["CMD"].str.strip("<>")
    w = (p["ts"] // W) * W
    keep = ~name.isin(exclude)
    q = p[keep].assign(
        st_running=p["State"].eq("R"), st_disk_wait=p["State"].eq("D"),
        st_zombie=p["State"].eq("Z"),  st_exited=p["State"].eq("E"),
        is_new=p["Status"].str.startswith("N", na=False),
        bad_exit=p["EXC"].fillna(0).ne(0),
        is_server=name.isin(servers),
    )
    g = q.groupby(w[keep])
    return pd.concat([
        g.size().rename("p_rows"),
        g["CPU"].agg(["mean", "max", "std"]).add_prefix("p_cpu_"),
        g[["TRUN", "TSLPI", "TSLPU"]].mean().add_prefix("p_mean_"),
        g[["st_running", "st_disk_wait", "st_zombie", "st_exited", "is_new", "bad_exit", "is_server"]]
            .mean().add_prefix("p_share_"),
    ], axis=1)


def disk_features(d, cfg):
    W = cfg["window"]["size_s"]
    exclude = set(cfg["window"]["exclude_programs"])
    name = d["CMD"].str.strip("<>")
    w = (d["ts"] // W) * W
    keep = ~name.isin(exclude)
    cols = ["RDDSK", "WRDSK", "WCANCL", "DSK"]
    dd = d[keep].assign(does_read=d["RDDSK"] > 0, does_write=d["WRDSK"] > 0)
    g = dd.groupby(w[keep])
    return pd.concat([
        g.size().rename("d_rows"),
        g[cols].mean().add_prefix("d_mean_"),
        g[cols].max().add_prefix("d_max_"),
        g[["does_read", "does_write"]].mean().add_prefix("d_share_"),
    ], axis=1)


def build_window_features(tables, cfg):
    """Process + disk window features with 5/15-minute look-back and change, plus label and block."""
    labels = window_labels(tables, cfg)
    volume = cfg["window"]["volume_features"]

    base = process_features(tables["process"], cfg).join(disk_features(tables["disk"], cfg), how="outer")
    base = base.reindex(labels.index)
    base["p_cpu_std"] = base["p_cpu_std"].fillna(0)          # one process row = zero spread

    res = [c for c in base.columns if c not in volume]
    feat = pd.concat([
        base,
        base[res].rolling(5,  min_periods=1).mean().add_suffix("_r5"),
        base[res].rolling(15, min_periods=1).mean().add_suffix("_r15"),
        base[res].diff().add_suffix("_d1"),
    ], axis=1)

    feat["label"] = labels
    feat["block"] = "none"
    for blk, ranges in cfg["split_utc"].items():
        feat.loc[in_ranges(feat.index, ranges), "block"] = blk
    return feat


def signed_log(x):
    """log scaling that keeps the sign (the _d1 features can be negative)."""
    return np.sign(x) * np.log1p(np.abs(x))


def add_relative_features(feat, cols, window_min):
    """For each column: (value - rolling median) / rolling MAD over the PREVIOUS window_min minutes.
    shift(1) keeps the current minute out of its own baseline, so it can run live on a gateway."""
    past = feat[cols].shift(1)
    med = past.rolling(window_min, min_periods=60).median()
    mad = (past - med).abs().rolling(window_min, min_periods=60).median()
    rel = ((feat[cols] - med) / (mad + 1e-6)).fillna(0)
    return rel.add_suffix(f"_rel{window_min}")


def build_hourly_baseline(feat, cols, normal_mask):
    """Frozen baseline per hour of day (UTC), from known-normal windows only.
    Returns the median and a spread that is never zero:
    MAD -> hourly std if MAD is 0 -> overall std if that is 0 too."""
    f = feat.loc[normal_mask, cols]
    hour = (f.index // 3600) % 24
    med = f.groupby(hour).median()
    mad = (f - med.reindex(hour).to_numpy()).abs().groupby(hour).median()
    std = f.groupby(hour).std()
    overall = f.std().where(lambda s: s > 0, 1.0)
    scale = mad.where(mad > 0, std)
    scale = scale.where(scale > 0).fillna(overall)
    return med, scale


SUMMARY = {"p_cpu_max": "cpu_max_cores", "p_share_is_new": "new_process_share",
           "p_share_is_server": "server_process_share", "d_max_WRDSK": "disk_write_kb_max"}


def resource_context(feat, cols, med, scale, top_n=3, cap=50, unusual_at=3, levels=None):
    """Per window: a short resource summary, the top_n most deviating features, and how many
    features are unusual (|deviation| > unusual_at spreads from the frozen hourly baseline).
    levels = (elevated, high) thresholds on n_unusual_features, e.g. from known-normal quantiles."""
    hour = (feat.index // 3600) % 24
    z = ((feat[cols] - med.reindex(hour).to_numpy()) / scale.reindex(hour).to_numpy()).clip(-cap, cap)
    out = feat[list(SUMMARY)].rename(columns=SUMMARY)
    out["top_deviations"] = z.abs().apply(lambda r: list(r.nlargest(top_n).index), axis=1)
    out["max_abs_deviation"] = z.abs().max(axis=1)
    out["n_unusual_features"] = (z.abs() > unusual_at).sum(axis=1)
    if levels is not None:
        e, h = levels
        n = out["n_unusual_features"]
        out["deviation_level"] = np.select([n > h, n > e], ["high", "elevated"], default="normal")
    return out