"""Train an exploratory 1D CNN on chronological TON_IoT Fridge sequences."""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import (accuracy_score, average_precision_score,
                             balanced_accuracy_score, confusion_matrix,
                             f1_score, precision_score, recall_score, roc_auc_score)
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

ROOT = Path(__file__).resolve().parents[2]
FEATURE = "fridge_temperature"


def build_windows(frame, length=30, stride=5, max_gap_seconds=5):
    """Build endpoint-labeled windows without crossing days or long gaps."""
    frame = frame.sort_values("timestamp").copy()
    gap = frame.timestamp.diff().dt.total_seconds().fillna(0)
    new_segment = gap.gt(max_gap_seconds) | frame.timestamp.dt.date.ne(
        frame.timestamp.shift().dt.date
    )
    frame["segment"] = new_segment.cumsum()
    values, labels, ends, types = [], [], [], []
    for _, segment in frame.groupby("segment", sort=False):
        x = segment[FEATURE].to_numpy(dtype=np.float32)
        y = segment.label.to_numpy(dtype=np.int64)
        ts = segment.timestamp.to_numpy()
        attack_type = segment.type.astype(str).str.strip().to_numpy()
        if len(segment) < length:
            continue
        for start in range(0, len(segment) - length + 1, stride):
            end = start + length - 1
            values.append(x[start:end + 1])
            labels.append(y[end])
            ends.append(ts[end])
            types.append(attack_type[end])
    if not values:
        raise ValueError("No windows were created; check sampling and window settings.")
    return (np.asarray(values, dtype=np.float32), np.asarray(labels, dtype=np.int64),
            np.asarray(ends), np.asarray(types, dtype=object))


class FridgeCNN(nn.Module):
    def __init__(self):
        super().__init__()
        self.features = nn.Sequential(
            nn.Conv1d(1, 16, kernel_size=5, padding=2),
            nn.ReLU(),
            nn.MaxPool1d(2),
            nn.Conv1d(16, 32, kernel_size=3, padding=1),
            nn.ReLU(),
            nn.AdaptiveAvgPool1d(1),
        )
        self.classifier = nn.Linear(32, 1)

    def forward(self, x):
        return self.classifier(self.features(x).squeeze(-1)).squeeze(-1)


def metrics(y, score, prediction):
    tn, fp, fn, tp = confusion_matrix(y, prediction, labels=[0, 1]).ravel()
    return {
        "accuracy": accuracy_score(y, prediction),
        "precision": precision_score(y, prediction, zero_division=0),
        "recall": recall_score(y, prediction, zero_division=0),
        "f1": f1_score(y, prediction, zero_division=0),
        "balanced_accuracy": balanced_accuracy_score(y, prediction),
        "roc_auc": roc_auc_score(y, score),
        "pr_auc": average_precision_score(y, score),
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", required=True, type=Path)
    parser.add_argument("--cutoff", default="2019-04-26")
    parser.add_argument("--epochs", type=int, default=10)
    parser.add_argument("--output", type=Path,
                        default=Path("docs/results/fridge_1d_cnn_comparison.csv"))
    parser.add_argument("--model-output", type=Path,
                        default=Path("models/fridge_1d_cnn.pth"))
    args = parser.parse_args()
    torch.manual_seed(42)
    np.random.seed(42)
    torch.set_num_threads(min(4, torch.get_num_threads()))

    raw = pd.read_csv(args.data)
    required = {"date", "time", FEATURE, "label", "type"}
    if missing := sorted(required - set(raw.columns)):
        raise ValueError(f"Missing required columns: {missing}")
    raw["timestamp"] = pd.to_datetime(
        raw.date.astype(str).str.strip() + " " + raw.time.astype(str).str.strip(),
        format="%d-%b-%y %H:%M:%S", errors="coerce")
    raw[FEATURE] = pd.to_numeric(raw[FEATURE], errors="coerce")
    raw.label = pd.to_numeric(raw.label, errors="coerce")
    if raw[["timestamp", FEATURE, "label"]].isna().any().any():
        raise ValueError("Missing or invalid timestamp, temperature, or label found.")
    raw.label = raw.label.astype(int)
    # A sequence needs one value per timestamp. Duplicate-time readings are
    # aggregated by median; inspection found no timestamp label/type conflicts.
    frame = raw.groupby("timestamp", as_index=False).agg(
        fridge_temperature=(FEATURE, "median"), label=("label", "first"),
        type=("type", "first"))
    cutoff = pd.Timestamp(args.cutoff).normalize()
    train_frame = frame.loc[frame.timestamp.dt.normalize() <= cutoff].copy()
    test_frame = frame.loc[frame.timestamp.dt.normalize() > cutoff].copy()

    train_x, train_y, _, _ = build_windows(train_frame)
    test_x, test_y, test_end, test_type = build_windows(test_frame)
    if set(train_y) != {0, 1} or set(test_y) != {0, 1}:
        raise ValueError("Both labels must occur in both windowed partitions.")
    # Fit scaling from training-window values only.
    mean = float(train_x.mean())
    std = float(train_x.std()) or 1.0
    train_x = (train_x - mean) / std
    test_x = (test_x - mean) / std
    train_tensor = torch.from_numpy(train_x[:, None, :])
    train_label = torch.from_numpy(train_y.astype(np.float32))
    test_tensor = torch.from_numpy(test_x[:, None, :])
    model = FridgeCNN()
    positives = float((train_y == 1).sum())
    negatives = float((train_y == 0).sum())
    loss_fn = nn.BCEWithLogitsLoss(pos_weight=torch.tensor(negatives / positives))
    optimizer = torch.optim.Adam(model.parameters(), lr=0.001)
    loader = DataLoader(TensorDataset(train_tensor, train_label),
                        batch_size=512, shuffle=True)
    model.train()
    for epoch in range(args.epochs):
        epoch_loss = 0.0
        for batch_x, batch_y in loader:
            optimizer.zero_grad()
            loss = loss_fn(model(batch_x), batch_y)
            loss.backward()
            optimizer.step()
            epoch_loss += loss.item() * len(batch_y)
        print(f"epoch {epoch + 1}/{args.epochs} weighted_loss={epoch_loss / len(train_y):.5f}")

    model.eval()
    with torch.no_grad():
        score = torch.sigmoid(model(test_tensor)).numpy()
    pred = (score >= 0.5).astype(int)
    record = {
        "model": "1d_cnn_30_timestamp_window_stride5",
        "dataset": "TON_IoT_Fridge",
        "split": "exploratory_chronological_holdout_already_used_by_logistic_baseline",
        "cutoff_inclusive": args.cutoff,
        "features": FEATURE,
        "window_timestamps": 30,
        "stride_timestamps": 5,
        "max_gap_seconds": 5,
        "aggregation": "median_per_timestamp",
        "threshold_rule": "probability >= 0.5",
        "train_windows": len(train_y), "test_windows": len(test_y),
        "train_normal_windows": int((train_y == 0).sum()),
        "train_attack_windows": int((train_y == 1).sum()),
        "test_normal_windows": int((test_y == 0).sum()),
        "test_attack_windows": int((test_y == 1).sum()),
        "epochs": args.epochs,
        **metrics(test_y, score, pred),
    }
    output = args.output if args.output.is_absolute() else ROOT / args.output
    model_path = args.model_output if args.model_output.is_absolute() else ROOT / args.model_output
    output.parent.mkdir(parents=True, exist_ok=True)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame([record]).to_csv(output, index=False)
    torch.save({"state_dict": model.state_dict(), "mean": mean, "std": std,
                "window_timestamps": 30, "stride_timestamps": 5,
                "max_gap_seconds": 5, "feature": FEATURE}, model_path)

    attack_rows = []
    for kind in sorted(set(test_type[test_y == 1])):
        mask = (test_y == 1) & (test_type == kind)
        detected = int(pred[mask].sum())
        attack_rows.append({"model": record["model"], "attack_type": kind,
                            "windows": int(mask.sum()), "detected": detected,
                            "recall": detected / int(mask.sum())})
    pd.DataFrame(attack_rows).to_csv(output.with_name("fridge_1d_cnn_attack_types.csv"), index=False)
    daily = pd.DataFrame({"date": pd.to_datetime(test_end).strftime("%Y-%m-%d"),
                          "label": test_y, "predicted": pred})
    normal = daily.loc[daily.label == 0].copy()
    day_rows = []
    for day, group in normal.groupby("date", sort=True):
        alarms = int(group.predicted.sum())
        day_rows.append({"model": record["model"], "date": day,
                         "normal_windows": len(group), "false_alarms": alarms,
                         "false_alarm_rate": alarms / len(group)})
    pd.DataFrame(day_rows).to_csv(output.with_name("fridge_1d_cnn_daily_false_alarms.csv"), index=False)
    print(json.dumps(record, indent=2, sort_keys=True))
    print("Metrics:", output)
    print("Model artifact:", model_path)
    print("Exploratory comparison only; the later-period holdout was examined previously.")


if __name__ == "__main__":
    main()
