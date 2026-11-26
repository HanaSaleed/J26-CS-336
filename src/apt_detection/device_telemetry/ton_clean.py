from pathlib import Path
import pandas as pd

UNIT = {"K": 1, "M": 1024, "G": 1024 ** 2}
MEM_COLS = ["MINFLT", "MAJFLT", "VSTEXT", "VSIZE", "RSIZE", "VGROW", "RGROW", "MEM"]
PROC_NUM = ["TRUN", "TSLPI", "TSLPU", "NICE", "PRI", "RTPR", "CPUNR", "EXC", "CPU"]
PATTERNS = {"disk": "*disk*", "memory": "*memory*", "process": "*process*"}


def not_number(s):
    return pd.to_numeric(s, errors="coerce").isna()


def to_kb(s):
    """'84K' -> 84, '1.2M' -> 1228.8, plain numbers are already KB, '-' -> missing."""
    s = s.str.strip().where(lambda x: x != "-")
    last = s.str[-1]
    unit = last.where(last.isin(list(UNIT)))
    num = pd.to_numeric(s.where(unit.isna(), s.str[:-1]), errors="coerce")
    return num * unit.map(UNIT).fillna(1)


def pct_to_fraction(s):
    """'11%' -> 0.11; plain values are already fractions."""
    is_pct = s.str.endswith("%", na=False)
    num = pd.to_numeric(s.str.rstrip("%"), errors="coerce")
    return num.where(~is_pct, num / 100)


def clean_ton(raw_dir, common_range_utc):
    start, end = [pd.Timestamp(x, tz="UTC").timestamp() for x in common_range_utc]
    tables, report = {}, {}

    for kind, pattern in PATTERNS.items():
        files = sorted(Path(raw_dir).glob(pattern))
        df = pd.concat([pd.read_csv(f, dtype=str) for f in files], ignore_index=True)
        r = {"files": ", ".join(f.name for f in files), "rows_raw": len(df)}

        df = df.drop_duplicates()
        r["exact_dups"] = r["rows_raw"] - len(df)

        conflict = df.duplicated(["ts", "PID"], keep=False)
        df = df[~conflict]
        r["conflict_rows"] = int(conflict.sum())

        t = pd.to_numeric(df["ts"])
        inside = (t >= start) & (t < end)
        df = df[inside]
        r["outside_range"] = int((~inside).sum())

        shifted = df["CMD"].eq("-")
        if kind == "disk":
            shifted |= df["WRDSK"].str.contains(" ", na=False)
        df = df[~shifted].copy()
        r["shifted_dropped"] = int(shifted.sum())

        if kind == "disk":
            for c in ["RDDSK", "WRDSK", "WCANCL"]:
                df[c] = to_kb(df[c])
            df["DSK"] = pct_to_fraction(df["DSK"])
        elif kind == "memory":
            df["corrupted"] = not_number(df["MAJFLT"]) | df["VGROW"].str.contains(" ", na=False)
            for c in MEM_COLS:
                df[c] = to_kb(df[c]).where(~df["corrupted"])
            r["corrupted_blanked"] = int(df["corrupted"].sum())
        else:
            df["Status"] = df["Status"].replace("0", "-")
            for c in PROC_NUM:
                df[c] = pd.to_numeric(df[c], errors="coerce")

        df["ts"] = pd.to_numeric(df["ts"])
        df["PID"] = pd.to_numeric(df["PID"])
        df["label"] = df["label"].astype(int)

        r["rows_kept"] = len(df)
        tables[kind] = df.sort_values("ts").reset_index(drop=True)
        report[kind] = r

    return tables, pd.DataFrame(report).T