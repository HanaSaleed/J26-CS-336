"""Compare four tabular candidates and a 1D CNN on identical Fridge time windows."""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.metrics import (accuracy_score, average_precision_score, balanced_accuracy_score,
                             confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score)
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

ROOT = Path(__file__).resolve().parents[2]
FEATURE = "fridge_temperature"


class FridgeCNN(nn.Module):
    def __init__(self):
        super().__init__()
        self.layers = nn.Sequential(
            nn.Conv1d(1, 16, kernel_size=5, padding=2), nn.ReLU(), nn.MaxPool1d(2),
            nn.Conv1d(16, 32, kernel_size=3, padding=1), nn.ReLU(),
            nn.AdaptiveAvgPool1d(1),
        )
        self.output = nn.Linear(32, 1)

    def forward(self, x):
        return self.output(self.layers(x).squeeze(-1)).squeeze(-1)


def make_windows(frame, length=30, stride=5, max_gap=5):
    frame = frame.sort_values("timestamp").copy()
    gap = frame.timestamp.diff().dt.total_seconds().fillna(0)
    day_change = frame.timestamp.dt.date.ne(frame.timestamp.shift().dt.date)
    frame["segment"] = (gap.gt(max_gap) | day_change).cumsum()
    xs, ys, ends, types = [], [], [], []
    for _, part in frame.groupby("segment", sort=False):
        values = part[FEATURE].to_numpy(dtype=np.float32)
        labels = part.label.to_numpy(dtype=np.int64)
        stamps = part.timestamp.to_numpy()
        kinds = part.type.astype(str).str.strip().to_numpy()
        for start in range(0, len(part) - length + 1, stride):
            end = start + length - 1
            xs.append(values[start:end + 1])
            ys.append(labels[end])
            ends.append(stamps[end])
            types.append(kinds[end])
    if not xs:
        raise ValueError("No windows were produced for this time partition.")
    return np.asarray(xs), np.asarray(ys), np.asarray(ends), np.asarray(types, dtype=object)


def evaluate(y, score, pred):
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
    parser.add_argument("--data", required=True, type=Path)
    parser.add_argument("--cutoff", default="2019-04-26")
    parser.add_argument("--epochs", type=int, default=10)
    args = parser.parse_args()
    torch.manual_seed(42)
    np.random.seed(42)
    torch.set_num_threads(min(4, torch.get_num_threads()))

    raw = pd.read_csv(args.data)
    needed = {"date", "time", FEATURE, "label", "type"}
    if missing := sorted(needed - set(raw.columns)):
        raise ValueError(f"Missing columns: {missing}")
    raw["timestamp"] = pd.to_datetime(raw.date.astype(str).str.strip() + " " +
        raw.time.astype(str).str.strip(), format="%d-%b-%y %H:%M:%S", errors="coerce")
    raw[FEATURE] = pd.to_numeric(raw[FEATURE], errors="coerce")
    raw["label"] = pd.to_numeric(raw.label, errors="coerce")
    if raw[["timestamp", FEATURE, "label"]].isna().any().any():
        raise ValueError("Invalid or missing timestamp, sensor reading, or target.")
    raw["label"] = raw.label.astype(int)
    # The sequence input needs a single reading per timestamp. Median aggregation
    # is justified by the inspection: repeated timestamps have consistent labels.
    data = raw.groupby("timestamp", as_index=False).agg(
        fridge_temperature=(FEATURE, "median"), label=("label", "first"), type=("type", "first"))
    cutoff = pd.Timestamp(args.cutoff).normalize()
    train_data = data.loc[data.timestamp.dt.normalize() <= cutoff]
    test_data = data.loc[data.timestamp.dt.normalize() > cutoff]
    train_x, train_y, _, _ = make_windows(train_data)
    test_x, test_y, test_end, test_type = make_windows(test_data)
    if set(train_y) != {0, 1} or set(test_y) != {0, 1}:
        raise ValueError("Both labels must occur in each window partition.")
    train_endpoint = train_x[:, -1].reshape(-1, 1)
    test_endpoint = test_x[:, -1].reshape(-1, 1)
    weights = np.where(train_y == 1, len(train_y) / (2 * (train_y == 1).sum()),
                       len(train_y) / (2 * (train_y == 0).sum()))

    models = [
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
    records, type_rows, daily_rows = [], [], []

    def record_model(name, score, pred, threshold_rule, extra=None):
        info = {"model": name, "dataset": "TON_IoT_Fridge",
                "split": "exploratory_chronological_holdout_previously_examined",
                "cutoff_inclusive": args.cutoff, "predictor": FEATURE,
                "evaluation_unit": "30 timestamp window endpoint; stride 5; max gap 5 seconds",
                "threshold_rule": threshold_rule,
                "train_windows": len(train_y), "test_windows": len(test_y),
                "train_normal_windows": int((train_y == 0).sum()),
                "train_attack_windows": int((train_y == 1).sum()),
                "test_normal_windows": int((test_y == 0).sum()),
                "test_attack_windows": int((test_y == 1).sum()),
                **evaluate(test_y, score, pred)}
        if extra:
            info.update(extra)
        records.append(info)
        for kind in sorted(set(test_type[test_y == 1])):
            mask = (test_y == 1) & (test_type == kind)
            hits = int(pred[mask].sum())
            type_rows.append({"model": name, "attack_type": kind,
                              "windows": int(mask.sum()), "detected": hits,
                              "recall": hits / int(mask.sum())})
        dates = pd.to_datetime(test_end).strftime("%Y-%m-%d")
        for day in sorted(set(dates[test_y == 0])):
            mask = (test_y == 0) & (dates == day)
            alarms = int(pred[mask].sum())
            daily_rows.append({"model": name, "date": day,
                               "normal_windows": int(mask.sum()),
                               "false_alarms": alarms,
                               "false_alarm_rate": alarms / int(mask.sum())})

    for name, model in models:
        if name == "hist_gradient_boosting_weighted":
            model.fit(train_endpoint, train_y, sample_weight=weights)
        else:
            model.fit(train_endpoint, train_y)
        score = model.predict_proba(test_endpoint)[:, 1]
        record_model(name, score, (score >= 0.5).astype(int), "probability >= 0.5")

    forest = IsolationForest(n_estimators=100, max_samples=2048,
                             contamination="auto", n_jobs=-1, random_state=42)
    normal_endpoint = train_endpoint[train_y == 0]
    forest.fit(normal_endpoint)
    normal_score = forest.decision_function(normal_endpoint)
    threshold = float(np.quantile(normal_score, 0.01))
    anomaly_score = -forest.decision_function(test_endpoint)
    anomaly_pred = (forest.decision_function(test_endpoint) < threshold).astype(int)
    record_model("isolation_forest_normal_only", anomaly_score, anomaly_pred,
                 "1st percentile of training-normal decision scores", {"threshold_value": threshold})

    # CNN uses every timestamp in each 30-reading window; tabular candidates use
    # that same window's endpoint value, so every model is scored on identical rows.
    mean, std = float(train_x.mean()), float(train_x.std()) or 1.0
    cx = torch.from_numpy(((train_x - mean) / std)[:, None, :].astype(np.float32))
    cy = torch.from_numpy(train_y.astype(np.float32))
    tx = torch.from_numpy(((test_x - mean) / std)[:, None, :].astype(np.float32))
    cnn = FridgeCNN()
    loss_fn = nn.BCEWithLogitsLoss(pos_weight=torch.tensor(float((train_y == 0).sum() / (train_y == 1).sum())))
    optimizer = torch.optim.Adam(cnn.parameters(), lr=0.001)
    loader = DataLoader(TensorDataset(cx, cy), batch_size=512, shuffle=True)
    cnn.train()
    for epoch in range(args.epochs):
        total = 0.0
        for bx, by in loader:
            optimizer.zero_grad()
            loss = loss_fn(cnn(bx), by)
            loss.backward()
            optimizer.step()
            total += loss.item() * len(by)
        print(f"CNN epoch {epoch + 1}/{args.epochs}: weighted_loss={total / len(cy):.5f}")
    cnn.eval()
    with torch.no_grad():
        cnn_score = torch.sigmoid(cnn(tx)).numpy()
    record_model("1d_cnn_30_timestamp_window", cnn_score,
                 (cnn_score >= 0.5).astype(int), "probability >= 0.5",
                 {"epochs": args.epochs, "duplicate_timestamp_aggregation": "median"})

    results = ROOT / "docs/results/fridge_all_models_comparison.csv"
    results.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(records).to_csv(results, index=False)
    pd.DataFrame(type_rows).to_csv(results.with_name("fridge_all_models_attack_types.csv"), index=False)
    pd.DataFrame(daily_rows).to_csv(results.with_name("fridge_all_models_daily_false_alarms.csv"), index=False)
    artifact = ROOT / "models/fridge_1d_cnn.pth"
    torch.save({"state_dict": cnn.state_dict(), "mean": mean, "std": std,
                "window_timestamps": 30, "stride_timestamps": 5,
                "max_gap_seconds": 5, "feature": FEATURE}, artifact)
    print(json.dumps({"source_rows": len(raw), "unique_timestamps": len(data),
                      "train_windows": len(train_y), "test_windows": len(test_y),
                      "test_attack_types": test_data.loc[test_data.label == 1, "type"].value_counts().to_dict(),
                      "results": str(results), "cnn_artifact": str(artifact)}, indent=2))
    print(pd.DataFrame(records)[["model", "accuracy", "precision", "recall", "f1",
        "balanced_accuracy", "roc_auc", "pr_auc"]].to_string(index=False))
    print("Exploratory only: this chronological holdout was previously examined; do not use to select/tune a final model.")


if __name__ == "__main__":
    main()
