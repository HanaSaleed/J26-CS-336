"""Verification tests for the device-telemetry component record (A decides, B informs/prioritises).
Run from the project root:  python scripts/test_component.py
Uses the two demo replays (same Branch A data; Branch B attack day vs normal day)."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "docs/results"
cfg = json.loads((ROOT / "configs/device_telemetry_combiner.json").read_text())
attack = [json.loads(l) for l in (RES / "component_demo_records.jsonl").read_text().splitlines()]
normal = [json.loads(l) for l in (RES / "component_demo_records_normal_day.jsonl").read_text().splitlines()]

failures = []
def test(cond, name):
    print(("  PASS  " if cond else "  FAIL  ") + name)
    if not cond:
        failures.append(name)

REQUIRED = {"window_start", "device_id", "verdict", "priority", "resource_context", "day_context", "triage", "provenance"}

def expected_priority(r):
    lvl, watch = r["verdict"]["level"], r["day_context"]["share_unusual_today"] > cfg["watch_threshold"]
    top = r["triage"]["percentile_today_so_far"] >= cfg["review_percentile"]
    if lvl == "alert":
        return "critical" if watch else "high"
    if lvl == "elevated":
        return "high" if watch else "medium"
    return "review" if (watch and top) else "low"

print("Format")
test(all(REQUIRED <= r.keys() for r in attack + normal), "every record has all required top-level fields")
test(all(r["verdict"]["source"].startswith("behaviour") for r in attack + normal), "verdict source is always Branch A")

print("Branch B never changes the verdict")
test(len(attack) == len(normal), "both replays have the same number of records")
test([r["window_start"] for r in attack] == [r["window_start"] for r in normal], "same timeline in both replays")
same = all(a["verdict"] == n["verdict"] for a, n in zip(attack, normal))
test(same, "verdicts identical whether Branch B shows an attack day or a normal day")

print("All Branch A alerts reach the output")
n_alert = sum(r["verdict"]["level"] == "alert" for r in attack)
test(n_alert > 0, f"alerts present in the output ({n_alert})")
test(all(r["priority"]["level"] in ("critical", "high") for r in attack + normal if r["verdict"]["level"] == "alert"),
     "every alert has priority critical or high")

print("Priority follows the configured rule")
test(all(r["priority"]["level"] == expected_priority(r) for r in attack + normal), "priority matches the rule in every record")
test(all(r["priority"]["level"] in ("low", "review") for r in attack + normal if r["verdict"]["level"] == "normal"),
     "Branch B alone never raises above 'review'")

print("Branch B escalates only when the device is unusual (descriptive)")
watch_a = sum(r["priority"]["device_on_watch"] for r in attack) / len(attack)
watch_n = sum(r["priority"]["device_on_watch"] for r in normal) / len(normal)
print(f"  info  share of minutes on watch: attack day {watch_a:.2f}, normal day {watch_n:.2f}")
test(watch_a > watch_n, "device is on watch more often on the attack day than on the normal day")

print(f"\n{len(failures)} failure(s)")
sys.exit(1 if failures else 0)