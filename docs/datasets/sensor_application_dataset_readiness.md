# Sensor and application dataset readiness

## Scope decision

The available TON_IoT Fridge table is a physical telemetry source. It contains `fridge_temperature`, `temp_condition`, `label`, `type`, `date`, and `time`. The current exploratory candidate comparison uses `fridge_temperature` as the only predictor. `temp_condition` is excluded because it is a coarse category derived from the same sensor reading. `date` and `time` define chronological partitions only. `label` is the binary target; `type` is kept for reporting and never passed to a model.

The local `train_test_network.csv` is a separate TON_IoT network-flow table, with flow statistics and DNS, SSL, and HTTP fields. It has 211,043 rows and 44 columns, including `label` and `type`, but no actual timestamp column. The `src_pkts` and `dst_pkts` fields are packet counts, not timestamps. Its schema and label counts are consistent with the TON_IoT network subset described by UNSW; however, this local copy has no accompanying provenance note. UNSW describes the collection as heterogeneous telemetry, OS, and network sources and notes that separate ground-truth event records contain timestamps. This particular flow CSV cannot currently be time-aligned with TON_IoT Fridge records or support a chronological network split. It may support a separate application/network-flow experiment after provenance and split limitations are documented, but it is not currently accepted as the paired application stream for sensor/application fusion. Source: https://research.unsw.edu.au/projects/toniot-datasets.

The local `UNIFIED_IIOT_APT_DATASET` folder has only an empty README. The separate Edge-IIoTset download documents sensor and network captures, but the available files do not establish a shared device, capture, or clock with the TON_IoT Fridge table. Combining these sources would not constitute validated sensor/application fusion.

## Fridge data quality decisions

Read-only inspection found 587,076 rows and no missing fields. All dates and temperatures parsed. Labels are 500,827 normal rows and 86,249 attack rows. Attack-type counts are backdoor 35,568; DDoS 10,233; injection 7,079; password 28,425; ransomware 2,902; and XSS 2,042. There are 54,514 exact-duplicate groups, accounting for 100,863 extra repeated rows. Repeated records are retained because the reason for repetition is not established. No normalized timestamp had a conflicting label or attack type.

## Exploratory chronological partition

The model script trains through 2019-04-26 inclusive and evaluates from 2019-04-27 onward. This gives 487,753 training rows and 99,323 later-period rows. The test period includes attack categories absent from training (backdoor, ransomware, XSS), while password occurs in both periods. This is a useful stress test of temporal/campaign shift, not an IID estimate.

The later-period results for a logistic-regression baseline have already been reported in `fridge_model_comparison.csv`. Accordingly, the candidate script's scores on the same later period are exploratory diagnostics only. They cannot support an unbiased final model choice or a confirmatory performance claim. The source file is read only; the model script writes only result CSVs under `docs/results`.

## Application-layer work still required

Before a combined sensor/application dataset is defensible, obtain application activity from the same device/testbed and capture period, identify its clock basis/time zone, document a deterministic matching window, and audit matched/unmatched records. Keep sensor-only and application-only analyses separate until those checks pass. A new campaign or capture is needed for an untouched final evaluation.


## Five-candidate comparison on a common window unit

Run `python experiments/physical_sensor/compare_fridge_all_models.py --data "PATH_TO_IoT_Fridge.csv"` in a Python environment with PyTorch. On Windows, the CNN was run in an isolated Python 3.12 `.venv` with CPU-only PyTorch; the existing Python 3.13 environment was not changed. PyTorch's Windows setup documentation currently lists Python 3.9–3.12 support: https://docs.pytorch.org/get-started/locally/.

The comparison includes Random Forest, Extra Trees, HistGradientBoosting, Isolation Forest, and a 1D CNN. All five use the same 15,725 training and 11,212 test windows. Each window contains 30 consecutive unique timestamps, advances by 5 timestamps, and is reset at day boundaries or gaps longer than 5 seconds. The CNN uses the complete window; the tabular models use the endpoint temperature. Duplicate readings at a timestamp are aggregated by median only for sequence construction; the row-based dataset remains unchanged. Training ends 2019-04-26, and evaluation starts 2019-04-27.

At the fixed 0.5 supervised threshold (and the Isolation Forest's training-normal 1% threshold), results are:

| Candidate | Recall | False-alarm rate | Balanced accuracy | ROC AUC | PR AUC |
|---|---:|---:|---:|---:|---:|
| Random Forest | 0.392 | 0.390 | 0.499 | 0.501 | 0.346 |
| Extra Trees | 0.530 | 0.516 | 0.504 | 0.509 | 0.351 |
| HistGradientBoosting | 0.550 | 0.528 | 0.509 | 0.513 | 0.352 |
| Isolation Forest | 0.021 | 0.020 | 0.501 | 0.487 | 0.340 |
| 1D CNN | 0.873 | 0.792 | 0.541 | 0.592 | 0.413 |

The CNN catches more attack windows but falsely alarms on about 79% of normal windows. Its attack-type report has only 45 password windows, so that subgroup estimate is especially unstable. Windows overlap, so test windows are correlated and should not be treated as 11,212 independent trials. The chronological holdout was also seen in an earlier logistic-regression experiment. These results are exploratory and do not establish a final model or an unbiased performance estimate. The full metrics, per-type recalls, and daily false-alarm rates are saved in `fridge_all_models_comparison.csv`, `fridge_all_models_attack_types.csv`, and `fridge_all_models_daily_false_alarms.csv`.

