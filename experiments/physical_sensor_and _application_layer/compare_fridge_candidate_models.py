"""Exploratory candidates for chronological TON_IoT Fridge anomaly detection."""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.metrics import (accuracy_score, average_precision_score,
                             balanced_accuracy_score, confusion_matrix,
                             f1_score, precision_score, recall_score, roc_auc_score)

FEATURE = "fridge_temperature"
REQUIRED = ["date", "time", "label", "type", FEATURE]
ROOT = Path(__file__).resolve().parents[2]


def load_data(path):
    frame = pd.read_csv(path)
    missing = sorted(set(REQUIRED) - set(frame.columns))
    if missing:
        raise ValueError(f"Missing required columns: {missing}")
    date = frame["date"].astype(str).str.strip()
    clock = frame["time"].astype(str).str.strip()
    frame["timestamp"] = pd.to_datetime(
        date + " " + clock, format="%d-%b-%y %H:%M:%S", errors="coerce"
    )
    frame[FEATURE] = pd.to_numeric(frame[FEATURE], errors="coerce")
    frame["label"] = pd.to_numeric(frame["label"], errors="coerce")
    if frame[["timestamp", FEATURE, "label"]].isna().any().any():
        raise ValueError("Missing or invalid timestamp, temperature, or label found.")
    frame["label"] = frame["label"].astype(int)
    if set(frame["label"].unique()) != {0, 1}:
        raise ValueError("Expected binary label values 0 and 1.")
    return frame


def get_metrics(y, probability, predicted):
    tn, fp, fn, tp = confusion_matrix(y, predicted, labels=[0, 1]).ravel()
    return {
        "accuracy": accuracy_score(y, predicted),
        "precision": precision_score(y, predicted, zero_division=0),
        "recall": recall_score(y, predicted, zero_division=0),
        "f1": f1_score(y, predicted, zero_division=0),
        "balanced_accuracy": balanced_accuracy_score(y, predicted),
        "roc_auc": roc_auc_score(y, probability),
        "pr_auc": average_precision_score(y, probability),
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", required=True, type=Path)
    parser.add_argument("--cutoff", default="2019-04-26")
    parser.add_argument("--output", type=Path,
                        default=Path("docs/results/fridge_candidate_model_comparison.csv"))
    args = parser.parse_args()

    frame = load_data(args.data)
    cutoff = pd.Timestamp(args.cutoff).normalize()
    days = frame["timestamp"].dt.normalize()
    train = frame.loc[days <= cutoff].copy()
    test = frame.loc[days > cutoff].copy()
    if train.empty or test.empty or set(train.label) != {0, 1} or set(test.label) != {0, 1}:
        raise ValueError("Cutoff must leave both labels in nonempty train and test periods.")

    x_train = train[[FEATURE]]
    x_test = test[[FEATURE]]
    y_train = train["label"].to_numpy()
    y_test = test["label"].to_numpy()
    weights = np.where(y_train == 1,
                       len(y_train) / (2 * np.sum(y_train == 1)),
                       len(y_train) / (2 * np.sum(y_train == 0)))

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
    for name, model in models:
        if name == "hist_gradient_boosting_weighted":
            model.fit(x_train, y_train, sample_weight=weights)
        else:
            model.fit(x_train, y_train)
        probability = model.predict_proba(x_test)[:, 1]
        predicted = (probability >= 0.5).astype(int)
        records.append({
            "model": name, "dataset": "TON_IoT_Fridge",
            "split": "exploratory_chronological_holdout_already_used_by_logistic_baseline",
            "cutoff_inclusive": args.cutoff, "features": FEATURE,
            "threshold_rule": "probability >= 0.5",
            "train_rows": len(train), "test_rows": len(test),
            **get_metrics(y_test, probability, predicted),
        })
        _add_diagnostics(type_rows, daily_rows, name, test, predicted)

    # Fit anomaly detector on normal training data only. Fix its cutoff from
    # the 1st percentile of training-normal decision scores (1% training FPR).
    normal_train = train.loc[train.label == 0, [FEATURE]]
    anomaly = IsolationForest(n_estimators=100, max_samples=2048,
                              contamination="auto", n_jobs=-1, random_state=42)
    anomaly.fit(normal_train)
    train_normal_score = anomaly.decision_function(normal_train)
    threshold = float(np.quantile(train_normal_score, 0.01))
    test_score = anomaly.decision_function(x_test)
    anomaly_pred = (test_score < threshold).astype(int)
    # Monotonic transformation for ranking metrics: lower IF score means more anomalous.
    anomaly_rank = -test_score
    records.append({
        "model": "isolation_forest_normal_only",
        "dataset": "TON_IoT_Fridge",
        "split": "exploratory_chronological_holdout_already_used_by_logistic_baseline",
        "cutoff_inclusive": args.cutoff, "features": FEATURE,
        "threshold_rule": "1st percentile of training-normal decision scores",
        "threshold_value": threshold,
        "train_rows": len(train), "test_rows": len(test),
        **get_metrics(y_test, anomaly_rank, anomaly_pred),
    })
    _add_diagnostics(type_rows, daily_rows, "isolation_forest_normal_only", test, anomaly_pred)

    output = args.output if args.output.is_absolute() else ROOT / args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(records).to_csv(output, index=False)
    pd.DataFrame(type_rows).to_csv(output.with_name("fridge_candidate_attack_types.csv"), index=False)
    pd.DataFrame(daily_rows).to_csv(output.with_name("fridge_candidate_daily_false_alarms.csv"), index=False)
    print(json.dumps({"rows": len(frame), "train_rows": len(train), "test_rows": len(test),
                      "train_types": train.loc[train.label == 1, "type"].value_counts().to_dict(),
                      "test_types": test.loc[test.label == 1, "type"].value_counts().to_dict(),
                      "results": str(output)}, indent=2))
    print(pd.DataFrame(records)[["model", "accuracy", "precision", "recall", "f1",
                                 "balanced_accuracy", "roc_auc", "pr_auc"]].to_string(index=False))
    print("Exploratory comparison only: this later-period holdout was reported before; do not select or tune a final model from it.")


def _add_diagnostics(type_rows, daily_rows, model_name, test, predicted):
    attack = test.loc[test.label == 1, ["type"]].copy()
    attack["detected"] = predicted[test.label.to_numpy() == 1]
    for kind, group in attack.groupby("type", sort=True):
        hits = int(group.detected.sum())
        type_rows.append({"model": model_name, "attack_type": kind,
                          "rows": len(group), "detected": hits,
                          "recall": hits / len(group)})
    normal = test.loc[test.label == 0, ["timestamp"]].copy()
    normal["false_alarm"] = predicted[test.label.to_numpy() == 0]
    normal["date"] = normal.timestamp.dt.strftime("%Y-%m-%d")
    for day, group in normal.groupby("date", sort=True):
        alarms = int(group.false_alarm.sum())
        daily_rows.append({"model": model_name, "date": day,
                           "normal_rows": len(group), "false_alarms": alarms,
                           "false_alarm_rate": alarms / len(group)})


if __name__ == "__main__":
    main()



