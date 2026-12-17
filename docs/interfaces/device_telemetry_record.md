# Device telemetry component — output record (v1.0)

One JSON record per device per 60-second window (UTC). The fusion engine should read
`verdict` and `priority` for decisions; all other fields are information.

| Field | Meaning |
| --- | --- |
| window_start | ISO time of the window start (UTC) |
| device_id | gateway / device identifier |
| verdict.level | `alert` / `elevated` / `normal` — from behavioural telemetry (Branch A) only |
| verdict.max_process_score | highest Branch A process score in the window (alert threshold 0.6638) |
| verdict.novel | Branch A novelty flag (One-Class SVM) |
| verdict.tactic | not predicted (binary detector) |
| priority.level | `critical` / `high` / `medium` / `review` / `low` — Branch A verdict combined with Branch B watch state |
| priority.device_on_watch | Branch B: device resource behaviour unusual today |
| resource_context.* | Branch B: CPU, new/server process shares, disk writes, top deviations, deviation level (descriptive) |
| day_context.share_unusual_today | Branch B: share of unusual minutes so far today (watch if > 0.10; exploratory) |
| triage.* | Branch B: resource score and its rank/percentile so far today |
| provenance | data sources and notes |

Rules are recorded in `configs/device_telemetry_combiner.json`.
Example records: `docs/results/component_demo_records.jsonl` (constructed demo timeline).