"""Verify that the device-telemetry component (Branch A, Branch B, component output) is complete.
Run from the project root:  python scripts/verify_device_telemetry.py
Reports what is present / missing; changes nothing."""
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "docs/results"
ok_count, problems = 0, []


def check(cond, label):
    global ok_count
    if cond:
        ok_count += 1
        print(f"  OK       {label}")
    else:
        problems.append(label)
        print(f"  MISSING  {label}")


def section(title):
    print(f"\n=== {title}")


# ---------------------------------------------------------------- configs
section("Configs")
cfgs = {
    "Branch A frozen detector": "configs/device_telemetry_final.json",
    "Branch B dataset/split/training": "configs/device_telemetry_ton.json",
    "Branch B v1 frozen": "configs/device_telemetry_ton_final.json",
    "Branch B v2 frozen": "configs/device_telemetry_ton_v2_final.json",
    "Component combiner": "configs/device_telemetry_combiner.json",
}
loaded = {}
for name, p in cfgs.items():
    f = ROOT / p
    try:
        loaded[name] = json.loads(f.read_text())
        check(True, f"{name}: {p} (valid JSON)")
    except Exception as e:
        check(False, f"{name}: {p} ({type(e).__name__})")

a = loaded.get("Branch A frozen detector", {})
check("cutoff_timestamp_utc" in a, "Branch A config has the held-out cut-off")
t = loaded.get("Branch B dataset/split/training", {})
for key in ["split_utc", "window", "training", "v2", "product_role_b"]:
    check(key in t, f"Branch B config has section '{key}'")
v1 = loaded.get("Branch B v1 frozen", {})
check(abs(v1.get("detector", {}).get("alert_threshold", 0) - 0.9641) < 1e-3, "Branch B v1 threshold = 0.9641")
v2 = loaded.get("Branch B v2 frozen", {})
check(abs(v2.get("detector", {}).get("alert_threshold", 0) - 0.575) < 1e-3, "Branch B v2 threshold = 0.575")
comb = loaded.get("Component combiner", {})
check("priority_rule" in comb and "watch_threshold" in comb, "Combiner config has priority rule and watch threshold")

# ---------------------------------------------------------------- results
section("Branch A results (docs/results)")
for f in ["README.md", "baselines_dev.csv", "model_screening_dev.csv", "ensemble_dev.csv",
          "threshold_selection_dev.csv", "heldout_process_level.csv", "heldout_by_tactic.csv",
          "heldout_window_level.csv", "heldout_novelty.csv", "heldout_behaviour_thresholds.csv"]:
    check((RES / f).exists(), f)

section("Branch B results (docs/results)")
for f in ["ton_cleaning_report.csv", "ton_window_summary.csv", "ton_cv_episodes.csv", "ton_cv_folds.csv",
          "ton_baselines_dev.csv", "ton_model_screening_dev.csv", "ton_recall_at_fpr_dev.csv",
          "ton_combination_dev.csv", "ton_heldout_summary.csv", "ton_heldout_budgets.csv",
          "ton_heldout_periods.csv", "ton_heldout_by_type.csv", "ton_heldout_score_by_day.csv",
          "ton_v2_cv_episodes.csv", "ton_v2_cv_folds.csv", "ton_v2_stage1_dev.csv",
          "ton_v2_screening_dev.csv", "ton_v2_combination_dev.csv", "ton_v2_demo_summary.csv",
          "ton_v2_demo_budgets.csv", "ton_v2_demo_periods.csv", "ton_v2_demo_by_type.csv",
          "ton_v2_demo_score_by_day.csv", "ton_v2_demo_baseline_contamination.csv",
          "ton_triage_precision_at_k.csv", "ton_triage_period_coverage.csv", "ton_context_level_by_day.csv"]:
    check((RES / f).exists(), f)

section("Component output")
check((RES / "component_demo_records.jsonl").exists(), "component_demo_records.jsonl")
rec_file = RES / "component_demo_records.jsonl"
if rec_file.exists():
    first = json.loads(rec_file.read_text().splitlines()[0])
    check("priority" in first and "verdict" in first, "demo records contain verdict + priority blocks")

# ---------------------------------------------------------------- code
section("Code (src/apt_detection/device_telemetry)")
SRC = ROOT / "src/apt_detection/device_telemetry"
expected = {
    "ton_clean.py": ["def clean_ton"],
    "ton_features.py": ["def build_window_features", "def signed_log", "def add_relative_features",
                        "def build_hourly_baseline", "def resource_context", "n_unusual_features"],
    "component_output.py": ["def branch_a_minutes", "def branch_b_minutes", "def build_record", '"priority"'],
}
for f, needles in expected.items():
    p = SRC / f
    text = p.read_text() if p.exists() else ""
    check(p.exists(), f)
    for n in needles:
        check(text.count(n) >= 1, f"{f} contains {n}")
    for n in [x for x in needles if x.startswith("def ")]:
        check(text.count(n) == 1, f"{f}: {n} defined exactly once")

# ---------------------------------------------------------------- models (local, usually git-ignored)
section("Models (local files; normally ignored by Git)")
for p in [v1.get("detector", {}).get("file"), v1.get("novelty", {}).get("file"),
          v2.get("detector", {}).get("file"), v2.get("novelty", {}).get("file"),
          "models/device_telemetry/ton/hourly_baseline_median.parquet",
          "models/device_telemetry/ton/hourly_baseline_scale.parquet",
          "models/device_telemetry/ton/context_levels.json"]:
    if p:
        check((ROOT / p).exists(), p)
check(any((ROOT / "models").rglob("*.joblib")) if (ROOT / "models").exists() else False,
      "at least one saved model file under models/")

# ---------------------------------------------------------------- notebooks
section("Notebooks (experiments/device_telemetry) — saved with outputs")
NB = ROOT / "experiments/device_telemetry"
for nb in sorted(NB.glob("*.ipynb")):
    try:
        cells = json.loads(nb.read_text(encoding="utf-8"))["cells"]
        code = [c for c in cells if c["cell_type"] == "code"]
        with_out = sum(1 for c in code if c.get("outputs"))
        check(with_out > 0, f"{nb.name}: {with_out}/{len(code)} code cells have saved outputs")
    except Exception as e:
        check(False, f"{nb.name} ({type(e).__name__})")

# ---------------------------------------------------------------- git
section("Git")
def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True).stdout.strip()

check(git("rev-parse", "--abbrev-ref", "HEAD") == "feature/device-telemetry", "on branch feature/device-telemetry")
check(git("check-ignore", "data/raw") != "", "data/ is ignored by Git")
tracked = git("ls-files", "docs/results").splitlines()
check(len(tracked) > 0, f"docs/results tracked by Git ({len(tracked)} files)")
untracked_results = [l for l in git("status", "--porcelain", "docs/results").splitlines() if l.startswith("??")]
check(not untracked_results, "no untracked result files" + (f" (untracked: {len(untracked_results)})" if untracked_results else ""))

# ---------------------------------------------------------------- summary
print(f"\n{ok_count} checks passed, {len(problems)} missing")
for p in problems:
    print("  -", p)