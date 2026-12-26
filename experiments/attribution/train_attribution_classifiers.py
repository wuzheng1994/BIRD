#!/usr/bin/env python3
"""Build and evaluate a three-feature BGP attribution dataset.

The unit of observation is an attribution candidate for a real event.  Features
are the event's path difference and propagation probability plus the candidate's
Replay delta C.  The binary label is one only when both the inferred event type
and candidate responsible AS match the frozen reference label.

Evaluation uses leave-one-event-out cross-validation.  All candidates derived
from one real event are therefore held out together.
"""

from __future__ import annotations

import argparse
import csv
import json
import warnings
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from sklearn.base import clone
from sklearn.dummy import DummyClassifier
from sklearn.exceptions import ConvergenceWarning
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import LeaveOneGroupOut
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier, export_text


FEATURES = ["path_difference", "propagation_probability", "delta_c"]
DISPUTED = "disputed_direction_or_identity"


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8-sig") as handle:
        return list(csv.DictReader(handle))


def as_float(value: str | None) -> float | None:
    if value is None or str(value).strip() == "":
        return None
    try:
        result = float(value)
    except ValueError:
        return None
    return result if np.isfinite(result) else None


def build_rows(events_path: Path, candidates_path: Path, include_disputed: bool) -> list[dict]:
    events = {row["event_name"]: row for row in read_csv(events_path)}
    rows: list[dict] = []
    for candidate in read_csv(candidates_path):
        event = events.get(candidate.get("event_name", ""))
        if not event or candidate.get("ok") != "True":
            continue
        if not include_disputed and event.get("label_status") == DISPUTED:
            continue

        path_difference = as_float(event.get("top_path_difference_dtw"))
        propagation = as_float(event.get("top_path_per_hop_propagation_probability"))
        delta_c = as_float(candidate.get("delta_c"))
        true_as = (event.get("label_true_as") or "").strip()
        expected_type = (event.get("label_expected_type") or "").strip()
        inferred_type = (event.get("inferred_type") or "").strip()
        candidate_as = (candidate.get("candidate_as") or "").strip()
        if None in (path_difference, propagation, delta_c) or not true_as or not expected_type:
            continue

        type_correct = int(inferred_type == expected_type)
        responsible_as_correct = int(candidate_as == true_as)
        label = int(type_correct == 1 and responsible_as_correct == 1)
        if label:
            error_kind = "correct"
        elif type_correct and not responsible_as_correct:
            error_kind = "wrong_as"
        elif not type_correct and responsible_as_correct:
            error_kind = "wrong_type"
        else:
            error_kind = "wrong_type_and_as"

        rows.append(
            {
                "event_id": event["event_name"],
                "candidate_as": candidate_as,
                "candidate_source": candidate.get("candidate_source", ""),
                "true_type": expected_type,
                "inferred_type": inferred_type,
                "true_responsible_as": true_as,
                "path_difference": path_difference,
                "propagation_probability": propagation,
                "delta_c": delta_c,
                "type_correct": type_correct,
                "responsible_as_correct": responsible_as_correct,
                "error_kind": error_kind,
                "label": label,
                "label_status": event.get("label_status", ""),
            }
        )
    return rows


def bootstrap_ci(y: np.ndarray, prob: np.ndarray, pred: np.ndarray, groups: np.ndarray,
                 iterations: int = 2000, seed: int = 42) -> dict[str, list[float]]:
    rng = np.random.default_rng(seed)
    unique_groups = np.unique(groups)
    by_group = {group: np.flatnonzero(groups == group) for group in unique_groups}
    samples: dict[str, list[float]] = defaultdict(list)
    for _ in range(iterations):
        chosen = rng.choice(unique_groups, size=len(unique_groups), replace=True)
        indexes = np.concatenate([by_group[group] for group in chosen])
        yy, pp, hh = y[indexes], prob[indexes], pred[indexes]
        samples["accuracy"].append(accuracy_score(yy, hh))
        samples["balanced_accuracy"].append(balanced_accuracy_score(yy, hh))
        if len(np.unique(yy)) == 2:
            samples["roc_auc"].append(roc_auc_score(yy, pp))
            samples["pr_auc"].append(average_precision_score(yy, pp))
    return {
        name: [float(np.quantile(values, 0.025)), float(np.quantile(values, 0.975))]
        for name, values in samples.items()
        if values
    }


def evaluate_model(name: str, estimator, x: np.ndarray, y: np.ndarray, groups: np.ndarray):
    logo = LeaveOneGroupOut()
    probabilities = np.full(len(y), np.nan, dtype=float)
    for train, test in logo.split(x, y, groups):
        fitted = clone(estimator)
        fitted.fit(x[train], y[train])
        probabilities[test] = fitted.predict_proba(x[test])[:, 1]
    if np.isnan(probabilities).any():
        raise RuntimeError(f"{name}: missing out-of-fold probabilities")
    predictions = (probabilities >= 0.5).astype(int)
    cm = confusion_matrix(y, predictions, labels=[0, 1])
    metrics = {
        "accuracy": float(accuracy_score(y, predictions)),
        "balanced_accuracy": float(balanced_accuracy_score(y, predictions)),
        "precision": float(precision_score(y, predictions, zero_division=0)),
        "recall": float(recall_score(y, predictions, zero_division=0)),
        "f1": float(f1_score(y, predictions, zero_division=0)),
        "roc_auc": float(roc_auc_score(y, probabilities)),
        "pr_auc": float(average_precision_score(y, probabilities)),
        "brier_score": float(brier_score_loss(y, probabilities)),
        "confusion_matrix": {
            "tn": int(cm[0, 0]), "fp": int(cm[0, 1]),
            "fn": int(cm[1, 0]), "tp": int(cm[1, 1]),
        },
        "event_bootstrap_95_ci": bootstrap_ci(y, probabilities, predictions, groups),
    }
    return metrics, probabilities, predictions


def write_dataset(path: Path, rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def write_predictions(path: Path, rows: list[dict], outputs: dict[str, tuple[np.ndarray, np.ndarray]]) -> None:
    fields = ["event_id", "candidate_as", "error_kind", "label"]
    for name in outputs:
        fields.extend([f"{name}_probability", f"{name}_prediction"])
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for index, row in enumerate(rows):
            output = {field: row[field] for field in fields[:4]}
            for name, (probability, prediction) in outputs.items():
                output[f"{name}_probability"] = float(probability[index])
                output[f"{name}_prediction"] = int(prediction[index])
            writer.writerow(output)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=Path, required=True)
    parser.add_argument("--candidates", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--include-disputed", action="store_true")
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)

    rows = build_rows(args.events, args.candidates, args.include_disputed)
    if not rows:
        raise SystemExit("No complete labeled rows")
    x = np.asarray([[row[feature] for feature in FEATURES] for row in rows], dtype=float)
    y = np.asarray([row["label"] for row in rows], dtype=int)
    groups = np.asarray([row["event_id"] for row in rows])

    models = {
        "majority_baseline": DummyClassifier(strategy="prior"),
        "decision_tree": DecisionTreeClassifier(
            max_depth=3, min_samples_leaf=4, class_weight="balanced", random_state=42
        ),
        "mlp": Pipeline(
            [
                ("scale", StandardScaler()),
                ("model", MLPClassifier(
                    hidden_layer_sizes=(8, 4), solver="lbfgs", alpha=0.05,
                    max_iter=3000, random_state=42,
                )),
            ]
        ),
    }

    warnings.filterwarnings("ignore", category=ConvergenceWarning)
    results = {}
    outputs = {}
    for name, estimator in models.items():
        metrics, probability, prediction = evaluate_model(name, estimator, x, y, groups)
        results[name] = metrics
        outputs[name] = (probability, prediction)

    final_tree = clone(models["decision_tree"]).fit(x, y)
    results["decision_tree"]["feature_importance"] = {
        feature: float(value) for feature, value in zip(FEATURES, final_tree.feature_importances_)
    }
    results["decision_tree"]["rules_fit_on_full_strict_cohort"] = export_text(
        final_tree, feature_names=FEATURES
    )

    summary = {
        "evaluation": "leave-one-event-out cross-validation",
        "threshold": 0.5,
        "features": FEATURES,
        "include_disputed": args.include_disputed,
        "rows": len(rows),
        "events": len(set(groups)),
        "class_counts": {str(key): value for key, value in sorted(Counter(y).items())},
        "error_kind_counts": dict(Counter(row["error_kind"] for row in rows)),
        "models": results,
        "limitations": [
            "Most negative rows are wrong-AS candidates; only naturally occurring wrong-type rows are present.",
            "Path difference and propagation probability are shared by candidates from the same event.",
            "Frozen workbook labels are conditional references rather than fully independent external ground truth.",
        ],
    }

    write_dataset(args.output_dir / "attribution_candidates_strict.csv", rows)
    write_predictions(args.output_dir / "oof_predictions.csv", rows, outputs)
    (args.output_dir / "metrics.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
