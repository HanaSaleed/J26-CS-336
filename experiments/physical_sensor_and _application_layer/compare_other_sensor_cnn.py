"""Compare 1D CNN and tabular candidates across non-Fridge TON_IoT sensors."""
import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (accuracy_score, average_precision_score, balanced_accuracy_score,
                             confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score)
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments/physical_sensor"))
from compare_telemetry_sensors import DATASETS, load_sensor_csv
DATASETS["modbus"] = {
    "file": "IoT_Modbus.csv",
    "numeric": ["FC1_Read_Input_Register", "FC2_Read_Discrete_Value",
                "FC3_Read_Holding_Register", "FC4_Read_Coil"],
    "categorical": [],
}

SENSORS = ["weather", "thermostat", "modbus", "gps_tracker", "garage_door", "motion_light"]
WINDOW, STRIDE, MAX_GAP = 30, 5, 5


class SensorCNN(nn.Module):
    def __init__(self, channels):
        super().__init__()
        self.features = nn.Sequential(
            nn.Conv1d(channels, 16, kernel_size=5, padding=2), nn.ReLU(), nn.MaxPool1d(2),
            nn.Conv1d(16, 32, kernel_size=3, padding=1), nn.ReLU(),
            nn.AdaptiveAvgPool1d(1),
        )
        self.output = nn.Linear(32, 1)

    def forward(self, x):
        return self.output(self.features(x).squeeze(-1)).squeeze(-1)


def first_mode(series):
    values = series.dropna()
    if values.empty:
        return np.nan
    return values.mode().iloc[0]


def make_windows(frame, matrix):
    gap = frame.timestamp.diff().dt.total_seconds().fillna(0).to_numpy()
    day_change = frame.timestamp.dt.date.ne(frame.timestamp.shift().dt.date).to_numpy()
    segment_id = np.cumsum((gap > MAX_GAP) | day_change)
    values, labels, ends, types, endpoint_indices = [], [], [], [], []
    for sid in np.unique(segment_id):
        ix = np.flatnonzero(segment_id == sid)
        if len(ix) < WINDOW:
            continue
        for start in range(0, len(ix) - WINDOW + 1, STRIDE):
            end_index = int(ix[start + WINDOW - 1])
            values.append(matrix[ix[start:start + WINDOW]])
            labels.append(int(frame.label.iloc[end_index]))
            ends.append(frame.timestamp.iloc[end_index])
            types.append(str(frame.type.iloc[end_index]).strip())
            endpoint_indices.append(end_index)
    if not values:
        raise ValueError("No 30-timestamp windows for this sensor/split.")
    return (np.asarray(values, dtype=np.float32), np.asarray(labels, dtype=np.int64),
            np.asarray(ends), np.asarray(types, dtype=object), np.asarray(endpoint_indices))


def calc_metrics(y, score, pred):
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {"accuracy": accuracy_score(y, pred),
            "precision": precision_score(y, pred, zero_division=0),
            "recall": recall_score(y, pred, zero_division=0),
            "f1": f1_score(y, pred, zero_division=0),
            "balanced_accuracy": balanced_accuracy_score(y, pred),
            "roc_auc": roc_auc_score(y, score),
            "pr_auc": average_precision_score(y, score),
            "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--cutoff", default="2019-04-26")
    parser.add_argument("--epochs", type=int, default=10)
    parser.add_argument("--output", type=Path,
                        default=Path("docs/results/ton_iot_other_sensor_model_comparison.csv"))
    args = parser.parse_args()
    data_dir = args.data_dir
    if not data_dir.is_absolute():
        data_dir = ROOT / data_dir
    torch.manual_seed(42)
    np.random.seed(42)
    torch.set_num_threads(min(4, torch.get_num_threads()))
    cutoff = pd.Timestamp(args.cutoff).normalize()
    results, type_rows, day_rows = [], [], []

    for sensor in SENSORS:
        cfg = DATASETS[sensor]
        frame, excluded, features = load_sensor_csv(sensor, data_dir)
        conflict = frame.groupby("timestamp").agg(
            label_n=("label", "nunique"), type_n=("type", "nunique"))
        if conflict.label_n.gt(1).any() or conflict.type_n.gt(1).any():
            raise ValueError(f"{sensor}: conflicting labels/types at a timestamp; investigate first.")
        aggregations = {column: (column, "median") for column in cfg["numeric"]}
        aggregations.update({column: (column, first_mode) for column in cfg["categorical"]})
        aggregations.update({"label": ("label", "first"), "type": ("type", "first")})
        unique = frame.groupby("timestamp", as_index=False).agg(**aggregations).sort_values("timestamp")
        train_mask = unique.timestamp.dt.normalize() <= cutoff
        train_rows = unique.loc[train_mask].copy().reset_index(drop=True)
        test_rows = unique.loc[~train_mask].copy().reset_index(drop=True)
        if set(train_rows.label) != {0, 1} or set(test_rows.label) != {0, 1}:
            raise ValueError(f"{sensor}: cutoff does not leave both labels on both sides.")

        numeric = cfg["numeric"]
        categorical = cfg["categorical"]
        transforms = []
        if numeric:
            transforms.append(("numeric", make_pipeline(
                SimpleImputer(strategy="median"), StandardScaler()), numeric))
        if categorical:
            transforms.append(("categorical", make_pipeline(
                SimpleImputer(strategy="constant", fill_value="<missing>"),
                OneHotEncoder(handle_unknown="ignore", sparse_output=False)), categorical))
        preprocessor = ColumnTransformer(transforms, sparse_threshold=0)
        train_matrix = preprocessor.fit_transform(train_rows[features]).astype(np.float32)
        test_matrix = preprocessor.transform(test_rows[features]).astype(np.float32)
        train_seq, train_y, _, _, train_endpoints = make_windows(train_rows, train_matrix)
        test_seq, test_y, test_end, test_type, test_endpoints = make_windows(test_rows, test_matrix)
        if set(train_y) != {0, 1} or set(test_y) != {0, 1}:
            raise ValueError(f"{sensor}: windowed data lost a label.")
        x_train = train_seq[:, -1, :]
        x_test = test_seq[:, -1, :]
        weights = np.where(train_y == 1, len(train_y) / (2 * (train_y == 1).sum()),
                           len(train_y) / (2 * (train_y == 0).sum()))
        test_dates = pd.to_datetime(test_end).strftime("%Y-%m-%d")

        def add_result(model_name, score, prediction, threshold, extra=None):
            record = {"sensor": sensor, "model": model_name,
                "split": "exploratory_chronological_holdout_previously_examined",
                "cutoff_inclusive": args.cutoff, "features": ";".join(features),
                "window_timestamps": WINDOW, "stride_timestamps": STRIDE,
                "max_gap_seconds": MAX_GAP, "train_windows": len(train_y),
                "test_windows": len(test_y), "train_attack_windows": int((train_y == 1).sum()),
                "test_attack_windows": int((test_y == 1).sum()), "excluded_undated_rows": excluded,
                "threshold_rule": threshold, **calc_metrics(test_y, score, prediction)}
            if extra:
                record.update(extra)
            results.append(record)
            for attack_type in sorted(set(test_type[test_y == 1])):
                mask = (test_y == 1) & (test_type == attack_type)
                detected = int(prediction[mask].sum())
                type_rows.append({"sensor": sensor, "model": model_name,
                    "attack_type": attack_type, "windows": int(mask.sum()),
                    "detected": detected, "recall": detected / int(mask.sum())})
            for day in sorted(set(test_dates[test_y == 0])):
                mask = (test_y == 0) & (test_dates == day)
                alarms = int(prediction[mask].sum())
                day_rows.append({"sensor": sensor, "model": model_name, "date": day,
                    "normal_windows": int(mask.sum()), "false_alarms": alarms,
                    "false_alarm_rate": alarms / int(mask.sum())})

        classifiers = [
            ("random_forest_balanced", RandomForestClassifier(
                n_estimators=100, max_depth=16, min_samples_leaf=50,
                class_weight="balanced_subsample", n_jobs=-1, random_state=42)),
            ("extra_trees_balanced", ExtraTreesClassifier(
                n_estimators=100, max_depth=16, min_samples_leaf=50,
                class_weight="balanced", n_jobs=-1, random_state=42)),
            ("hist_gradient_boosting_weighted", HistGradientBoostingClassifier(
                max_iter=150, learning_rate=0.08, max_leaf_nodes=15,
                l2_regularization=1.0, random_state=42)),
        ]
        for name, model in classifiers:
            if name == "hist_gradient_boosting_weighted":
                model.fit(x_train, train_y, sample_weight=weights)
            else:
                model.fit(x_train, train_y)
            score = model.predict_proba(x_test)[:, 1]
            add_result(name, score, (score >= 0.5).astype(int), "probability >= 0.5")

        normal_x = x_train[train_y == 0]
        isolation = IsolationForest(n_estimators=100, max_samples=2048,
                                    contamination="auto", n_jobs=-1, random_state=42)
        isolation.fit(normal_x)
        normal_scores = isolation.decision_function(normal_x)
        threshold = float(np.quantile(normal_scores, 0.01))
        test_scores = isolation.decision_function(x_test)
        add_result("isolation_forest_normal_only", -test_scores,
                   (test_scores < threshold).astype(int),
                   "1st percentile of training-normal decision scores", {"threshold_value": threshold})

        channels = train_seq.shape[2]
        cnn = SensorCNN(channels)
        train_tensor = torch.from_numpy(train_seq.transpose(0, 2, 1).astype(np.float32))
        test_tensor = torch.from_numpy(test_seq.transpose(0, 2, 1).astype(np.float32))
        label_tensor = torch.from_numpy(train_y.astype(np.float32))
        loss_fn = nn.BCEWithLogitsLoss(pos_weight=torch.tensor(
            float((train_y == 0).sum() / (train_y == 1).sum())))
        optimizer = torch.optim.Adam(cnn.parameters(), lr=0.001)
        loader = DataLoader(TensorDataset(train_tensor, label_tensor), batch_size=512, shuffle=True)
        cnn.train()
        for epoch in range(args.epochs):
            total = 0.0
            for batch_x, batch_y in loader:
                optimizer.zero_grad()
                loss = loss_fn(cnn(batch_x), batch_y)
                loss.backward()
                optimizer.step()
                total += loss.item() * len(batch_y)
        cnn.eval()
        with torch.no_grad():
            score = torch.sigmoid(cnn(test_tensor)).numpy()
        add_result("1d_cnn_30_timestamp_window", score, (score >= 0.5).astype(int),
                   "probability >= 0.5", {"epochs": args.epochs})
        print(f"{sensor}: timestamps={len(unique):,}; windows={len(train_y):,}/{len(test_y):,}; "
              f"features={train_seq.shape[2]}; excluded undated rows={excluded:,}")
        del frame, unique, train_rows, test_rows, train_seq, test_seq, train_matrix, test_matrix

    output = args.output if args.output.is_absolute() else ROOT / args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(results).to_csv(output, index=False)
    pd.DataFrame(type_rows).to_csv(output.with_name("ton_iot_other_sensor_attack_types.csv"), index=False)
    pd.DataFrame(day_rows).to_csv(output.with_name("ton_iot_other_sensor_daily_false_alarms.csv"), index=False)
    summary = pd.DataFrame(results)[["sensor", "model", "train_windows", "test_windows",
        "recall", "balanced_accuracy", "roc_auc", "pr_auc"]]
    # Add false-alarm rate directly from each row's confusion matrix.
    all_rows = pd.DataFrame(results)
    summary["false_alarm_rate"] = all_rows.fp / (all_rows.fp + all_rows.tn)
    print("\nExploratory results saved to:", output)
    print(summary.to_string(index=False))
    print("The same previously examined date holdout is reused; do not select a final model from it.")


if __name__ == "__main__":
    main()


