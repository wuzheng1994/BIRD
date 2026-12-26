#!/usr/bin/env python3
"""Compare 3-feature, 13-feature, and mixed numeric/categorical classifiers."""

from __future__ import annotations

import argparse
import csv
import json
import warnings
from collections import Counter
from pathlib import Path

import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.dummy import DummyClassifier
from sklearn.exceptions import ConvergenceWarning
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

from train_attribution_classifiers import as_float, evaluate_model, read_csv


BASE_FEATURES = ["path_difference", "propagation_probability", "delta_c"]
NUMERIC_FEATURES = BASE_FEATURES + [
    "mean_edge_probability",
    "max_edge_probability",
    "minimum_edge_probability",
    "propagation_edge_count",
    "case_similarity",
    "counterfactual_similarity",
    "coverage",
    "rib_path_length",
    "update_path_length",
    "path_length_change",
]
NONREDUNDANT_NUMERIC_FEATURES = [
    feature for feature in NUMERIC_FEATURES
    if feature not in {"case_similarity", "counterfactual_similarity"}
]
CATEGORICAL_FEATURES = ["inferred_type", "prefix_relation"]
ALL_FEATURES = NUMERIC_FEATURES + CATEGORICAL_FEATURES
DISPUTED = "disputed_direction_or_identity"


def path_length(value: str | None) -> float | None:
    tokens = [token for token in str(value or "").replace(",", " ").split() if token]
    return float(len(tokens)) if tokens else None


def build_rows(events_path: Path, candidates_path: Path, include_disputed: bool) -> list[dict]:
    events = {row["event_name"]: row for row in read_csv(events_path)}
    rows: list[dict] = []
    for candidate in read_csv(candidates_path):
        event = events.get(candidate.get("event_name", ""))
        if not event or candidate.get("ok") != "True":
            continue
        if not include_disputed and event.get("label_status") == DISPUTED:
            continue

        base = {
            "path_difference": as_float(event.get("top_path_difference_dtw")),
            "propagation_probability": as_float(event.get("top_path_per_hop_propagation_probability")),
            "delta_c": as_float(candidate.get("delta_c")),
        }
        expected_type = (event.get("label_expected_type") or "").strip()
        true_as = (event.get("label_true_as") or "").strip()
        inferred_type = (event.get("inferred_type") or "").strip()
        candidate_as = (candidate.get("candidate_as") or "").strip()
        if any(value is None for value in base.values()) or not expected_type or not true_as:
            continue

        rib_length = path_length(event.get("top_rib_path"))
        update_length = path_length(event.get("top_update_path"))
        row = {
            "event_id": event["event_name"],
            "candidate_as": candidate_as,
            "candidate_source": candidate.get("candidate_source", ""),
            "true_type": expected_type,
            "true_responsible_as": true_as,
            **base,
            "mean_edge_probability": as_float(event.get("mean_edge_propagation_probability")),
            "max_edge_probability": as_float(event.get("max_edge_propagation_probability")),
            "minimum_edge_probability": as_float(event.get("top_path_minimum_edge_probability")),
            "propagation_edge_count": as_float(event.get("propagation_edge_count")),
            "case_similarity": as_float(candidate.get("case_similarity")),
            "counterfactual_similarity": as_float(candidate.get("counterfactual_similarity")),
            "coverage": as_float(candidate.get("coverage")),
            "rib_path_length": rib_length,
            "update_path_length": update_length,
            "path_length_change": (
                update_length - rib_length
                if rib_length is not None and update_length is not None else None
            ),
            "inferred_type": inferred_type or None,
            "prefix_relation": (event.get("top_prefix_relation") or "").strip() or None,
            "type_correct": int(inferred_type == expected_type),
            "responsible_as_correct": int(candidate_as == true_as),
            "label_status": event.get("label_status", ""),
        }
        row["label"] = int(row["type_correct"] and row["responsible_as_correct"])
        if row["label"]:
            row["error_kind"] = "correct"
        elif row["type_correct"]:
            row["error_kind"] = "wrong_as"
        elif row["responsible_as_correct"]:
            row["error_kind"] = "wrong_type"
        else:
            row["error_kind"] = "wrong_type_and_as"
        rows.append(row)
    return rows


def matrix(rows: list[dict]) -> np.ndarray:
    values = []
    for row in rows:
        record = []
        for feature in ALL_FEATURES:
            value = row.get(feature)
            record.append(np.nan if value is None else value)
        values.append(record)
    return np.asarray(values, dtype=object)


def make_preprocessor(numeric: list[str], categorical: list[str], scale: bool):
    numeric_indexes = [ALL_FEATURES.index(feature) for feature in numeric]
    categorical_indexes = [ALL_FEATURES.index(feature) for feature in categorical]
    numeric_steps = [("impute", SimpleImputer(strategy="median"))]
    if scale:
        numeric_steps.append(("scale", StandardScaler()))
    transformers = [("numeric", Pipeline(numeric_steps), numeric_indexes)]
    if categorical:
        transformers.append(
            (
                "categorical",
                Pipeline([
                    ("impute", SimpleImputer(strategy="most_frequent")),
                    ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
                ]),
                categorical_indexes,
            )
        )
    return ColumnTransformer(transformers, remainder="drop", sparse_threshold=0)


def make_models(numeric: list[str], categorical: list[str]):
    return {
        "decision_tree": Pipeline([
            ("prepare", make_preprocessor(numeric, categorical, scale=False)),
            ("model", DecisionTreeClassifier(
                max_depth=3, min_samples_leaf=4, class_weight="balanced", random_state=42
            )),
        ]),
        "mlp": Pipeline([
            ("prepare", make_preprocessor(numeric, categorical, scale=True)),
            ("model", MLPClassifier(
                hidden_layer_sizes=(8, 4), solver="lbfgs", alpha=0.05,
                max_iter=3000, random_state=42,
            )),
        ]),
        "random_forest": Pipeline([
            ("prepare", make_preprocessor(numeric, categorical, scale=False)),
            ("model", RandomForestClassifier(
                n_estimators=500,
                max_depth=5,
                min_samples_leaf=3,
                max_features="sqrt",
                class_weight="balanced_subsample",
                random_state=42,
                n_jobs=-1,
            )),
        ]),
    }


def write_dataset(path: Path, rows: list[dict]) -> None:
    fields = [
        "event_id", "candidate_as", "candidate_source", "true_type",
        "true_responsible_as", *ALL_FEATURES, "type_correct",
        "responsible_as_correct", "error_kind", "label", "label_status",
    ]
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=Path, required=True)
    parser.add_argument("--candidates", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--include-disputed", action="store_true")
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)

    rows = build_rows(args.events, args.candidates, args.include_disputed)
    x = matrix(rows)
    y = np.asarray([row["label"] for row in rows], dtype=int)
    groups = np.asarray([row["event_id"] for row in rows])
    feature_sets = {
        "base_3": {"numeric": BASE_FEATURES, "categorical": []},
        "numeric_11_without_replay_components": {
            "numeric": NONREDUNDANT_NUMERIC_FEATURES,
            "categorical": [],
        },
        "numeric_13": {"numeric": NUMERIC_FEATURES, "categorical": []},
        "numeric_13_plus_categories": {
            "numeric": NUMERIC_FEATURES,
            "categorical": CATEGORICAL_FEATURES,
        },
    }

    warnings.filterwarnings("ignore", category=ConvergenceWarning)
    results = {}
    prediction_columns: dict[str, tuple[np.ndarray, np.ndarray]] = {}

    baseline_metrics, baseline_prob, baseline_pred = evaluate_model(
        "majority_baseline", DummyClassifier(strategy="prior"), x, y, groups
    )
    for set_name, config in feature_sets.items():
        set_results = {
            "raw_numeric_features": config["numeric"],
            "raw_categorical_features": config["categorical"],
            "raw_feature_count": len(config["numeric"]) + len(config["categorical"]),
            "models": {},
        }
        for model_name, estimator in make_models(config["numeric"], config["categorical"]).items():
            metrics, probability, prediction = evaluate_model(
                f"{set_name}_{model_name}", estimator, x, y, groups
            )
            final = estimator.fit(x, y)
            transformed = final.named_steps["prepare"].transform(x)
            metrics["encoded_feature_count"] = int(transformed.shape[1])
            if model_name in {"decision_tree", "random_forest"}:
                names = final.named_steps["prepare"].get_feature_names_out()
                importances = final.named_steps["model"].feature_importances_
                metrics["encoded_feature_importance"] = {
                    str(name): float(value)
                    for name, value in sorted(
                        zip(names, importances), key=lambda item: item[1], reverse=True
                    )
                }
            set_results["models"][model_name] = metrics
            prediction_columns[f"{set_name}_{model_name}"] = (probability, prediction)
        results[set_name] = set_results

    missing_counts = {
        feature: sum(row.get(feature) is None for row in rows) for feature in ALL_FEATURES
    }
    summary = {
        "evaluation": "leave-one-event-out cross-validation",
        "threshold": 0.5,
        "include_disputed": args.include_disputed,
        "rows": len(rows),
        "events": len(set(groups)),
        "class_counts": {str(key): value for key, value in sorted(Counter(y).items())},
        "error_kind_counts": dict(Counter(row["error_kind"] for row in rows)),
        "missing_value_counts_before_foldwise_imputation": missing_counts,
        "majority_baseline": baseline_metrics,
        "feature_sets": results,
    }

    write_dataset(args.output_dir / "attribution_candidates_extended.csv", rows)
    prediction_path = args.output_dir / "oof_predictions_feature_comparison.csv"
    with prediction_path.open("w", newline="", encoding="utf-8-sig") as handle:
        fields = ["event_id", "candidate_as", "error_kind", "label"]
        for name in prediction_columns:
            fields.extend([f"{name}_probability", f"{name}_prediction"])
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for index, row in enumerate(rows):
            record = {field: row[field] for field in fields[:4]}
            for name, (probability, prediction) in prediction_columns.items():
                record[f"{name}_probability"] = float(probability[index])
                record[f"{name}_prediction"] = int(prediction[index])
            writer.writerow(record)
    (args.output_dir / "metrics_feature_comparison.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
