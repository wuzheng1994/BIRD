#!/usr/bin/env python3
"""Improve attribution judgement with event-relative candidate features.

The evaluation unit remains an attribution candidate, while every outer test
fold contains one complete event.  Event-relative features use only candidates
from the same event and never use labels, so they are available at inference
time without leaking the held-out answer.
"""

from __future__ import annotations

import argparse
import csv
import json
import warnings
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from sklearn.ensemble import ExtraTreesClassifier, GradientBoostingClassifier, RandomForestClassifier
from sklearn.exceptions import ConvergenceWarning
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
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
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier
from sklearn.base import clone


BASE_11 = [
    "path_difference", "propagation_probability", "delta_c",
    "mean_edge_probability", "max_edge_probability", "minimum_edge_probability",
    "propagation_edge_count", "coverage", "rib_path_length",
    "update_path_length", "path_length_change",
]
CANDIDATE_FEATURES = ["delta_c", "coverage", "case_similarity", "counterfactual_similarity"]
TOPOLOGY_FEATURES = [
    "candidate_on_top_rib_path", "candidate_on_top_update_path",
    "candidate_on_both_top_paths", "candidate_update_only",
    "top_rib_distance_to_origin", "top_update_distance_to_origin",
    "top_rib_position_normalized", "top_update_position_normalized",
    "rib_path_presence_rate", "update_path_presence_rate",
    "rib_origin_rate", "update_origin_rate",
    "mean_rib_distance_to_origin", "mean_update_distance_to_origin",
    "propagation_in_degree", "propagation_out_degree",
    "propagation_incident_degree", "mean_in_edge_probability",
    "mean_out_edge_probability", "max_incident_edge_probability",
]
DELTA_RELATED_EXACT = {
    "delta_c", "case_similarity", "counterfactual_similarity",
    "delta_x_coverage", "delta_plus_coverage", "delta_coverage_abs_gap",
    "positive_support_count", "joint_max_support_count",
}


def is_delta_related(feature: str) -> bool:
    return feature in DELTA_RELATED_EXACT or feature.startswith(
        ("delta_c_", "case_similarity_", "counterfactual_similarity_")
    )


def read_rows(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8-sig") as handle:
        rows = list(csv.DictReader(handle))
    numeric = set(BASE_11 + ["case_similarity", "counterfactual_similarity"])
    for row in rows:
        for feature in numeric:
            value = row.get(feature, "")
            row[feature] = float(value) if value not in (None, "") else np.nan
        row["label"] = int(row["label"])
    return rows


def path_tokens(value: str | None) -> list[str]:
    return [token for token in str(value or "").replace(",", " ").split() if token]


def add_topology_features(
    rows: list[dict], events_path: Path, edges_path: Path, path_differences_path: Path
) -> list[dict]:
    with events_path.open(newline="", encoding="utf-8-sig") as handle:
        events = {row["event_name"]: row for row in csv.DictReader(handle)}
    with edges_path.open(newline="", encoding="utf-8-sig") as handle:
        edges = list(csv.DictReader(handle))
    with path_differences_path.open(newline="", encoding="utf-8-sig") as handle:
        differences = list(csv.DictReader(handle))

    edges_by_event: dict[str, list[dict]] = defaultdict(list)
    paths_by_event: dict[str, list[dict]] = defaultdict(list)
    for edge in edges:
        edges_by_event[edge["event_name"]].append(edge)
    for difference in differences:
        paths_by_event[difference["event_name"]].append(difference)

    def path_stats(paths: list[list[str]], candidate: str) -> tuple[float, float, float]:
        if not paths:
            return 0.0, 0.0, 0.0
        present = [path for path in paths if candidate in path]
        if not present:
            return 0.0, 0.0, 0.0
        origin = sum(path[-1] == candidate for path in present) / len(paths)
        distances = [len(path) - 1 - max(i for i, value in enumerate(path) if value == candidate) for path in present]
        return len(present) / len(paths), origin, float(np.mean(distances))

    for row in rows:
        event_id = row["event_id"]
        candidate = str(row["candidate_as"])
        event = events.get(event_id, {})
        top_rib = path_tokens(event.get("top_rib_path"))
        top_update = path_tokens(event.get("top_update_path"))
        on_rib = candidate in top_rib
        on_update = candidate in top_update
        rib_index = max((i for i, value in enumerate(top_rib) if value == candidate), default=-1)
        update_index = max((i for i, value in enumerate(top_update) if value == candidate), default=-1)
        row["candidate_on_top_rib_path"] = float(on_rib)
        row["candidate_on_top_update_path"] = float(on_update)
        row["candidate_on_both_top_paths"] = float(on_rib and on_update)
        row["candidate_update_only"] = float(on_update and not on_rib)
        row["top_rib_distance_to_origin"] = float(len(top_rib) - 1 - rib_index) if on_rib else float(len(top_rib) + 1)
        row["top_update_distance_to_origin"] = float(len(top_update) - 1 - update_index) if on_update else float(len(top_update) + 1)
        row["top_rib_position_normalized"] = rib_index / max(len(top_rib) - 1, 1) if on_rib else -1.0
        row["top_update_position_normalized"] = update_index / max(len(top_update) - 1, 1) if on_update else -1.0

        event_paths = paths_by_event.get(event_id, [])
        rib_paths = [path_tokens(item.get("rib_path")) for item in event_paths]
        update_paths = [path_tokens(item.get("update_path")) for item in event_paths]
        rib_presence, rib_origin, rib_distance = path_stats(rib_paths, candidate)
        update_presence, update_origin, update_distance = path_stats(update_paths, candidate)
        row["rib_path_presence_rate"] = rib_presence
        row["update_path_presence_rate"] = update_presence
        row["rib_origin_rate"] = rib_origin
        row["update_origin_rate"] = update_origin
        row["mean_rib_distance_to_origin"] = rib_distance
        row["mean_update_distance_to_origin"] = update_distance

        event_edges = edges_by_event.get(event_id, [])
        incoming = [float(edge["propagation_probability"]) for edge in event_edges if edge["to_as"] == candidate]
        outgoing = [float(edge["propagation_probability"]) for edge in event_edges if edge["from_as"] == candidate]
        incident = incoming + outgoing
        row["propagation_in_degree"] = float(len(incoming))
        row["propagation_out_degree"] = float(len(outgoing))
        row["propagation_incident_degree"] = float(len(incident))
        row["mean_in_edge_probability"] = float(np.mean(incoming)) if incoming else 0.0
        row["mean_out_edge_probability"] = float(np.mean(outgoing)) if outgoing else 0.0
        row["max_incident_edge_probability"] = float(np.max(incident)) if incident else 0.0
    return rows


def descending_rank(values: np.ndarray) -> np.ndarray:
    """Dense rank scaled to [0, 1], where 1 is the largest value."""
    finite = np.where(np.isfinite(values), values, -np.inf)
    unique = np.unique(finite)
    if len(unique) == 1:
        return np.ones(len(values), dtype=float)
    mapping = {value: index / (len(unique) - 1) for index, value in enumerate(unique)}
    return np.asarray([mapping[value] for value in finite], dtype=float)


def engineer(rows: list[dict]) -> tuple[list[dict], list[str]]:
    groups: dict[str, list[int]] = defaultdict(list)
    for index, row in enumerate(rows):
        groups[row["event_id"]].append(index)

    relative_names: list[str] = ["event_candidate_count"]
    for feature in CANDIDATE_FEATURES:
        relative_names.extend([
            f"{feature}_event_rank",
            f"{feature}_minus_event_mean",
            f"{feature}_event_zscore",
            f"{feature}_gap_to_event_max",
            f"{feature}_is_event_max",
            f"{feature}_event_max_tie_count",
        ])
    interaction_names = [
        "delta_x_coverage",
        "delta_plus_coverage",
        "delta_coverage_abs_gap",
        "positive_support_count",
        "joint_max_support_count",
    ]

    for indexes in groups.values():
        for index in indexes:
            rows[index]["event_candidate_count"] = float(len(indexes))
        for feature in CANDIDATE_FEATURES:
            values = np.asarray([rows[index][feature] for index in indexes], dtype=float)
            finite = values[np.isfinite(values)]
            mean = float(np.mean(finite)) if len(finite) else 0.0
            std = float(np.std(finite)) if len(finite) else 0.0
            maximum = float(np.max(finite)) if len(finite) else 0.0
            ranks = descending_rank(values)
            tie_count = int(np.sum(np.isclose(values, maximum, equal_nan=False)))
            for position, index in enumerate(indexes):
                value = values[position]
                safe = value if np.isfinite(value) else mean
                rows[index][f"{feature}_event_rank"] = float(ranks[position])
                rows[index][f"{feature}_minus_event_mean"] = float(safe - mean)
                rows[index][f"{feature}_event_zscore"] = float((safe - mean) / std) if std else 0.0
                rows[index][f"{feature}_gap_to_event_max"] = float(maximum - safe)
                rows[index][f"{feature}_is_event_max"] = float(np.isclose(safe, maximum))
                rows[index][f"{feature}_event_max_tie_count"] = float(tie_count)

    for row in rows:
        delta = float(row["delta_c"])
        coverage = float(row["coverage"])
        row["delta_x_coverage"] = delta * coverage
        row["delta_plus_coverage"] = delta + coverage
        row["delta_coverage_abs_gap"] = abs(delta - coverage)
        row["positive_support_count"] = float(sum(row[name] > 0 for name in CANDIDATE_FEATURES))
        row["joint_max_support_count"] = float(sum(row[f"{name}_is_event_max"] for name in CANDIDATE_FEATURES))

    features = BASE_11 + ["case_similarity", "counterfactual_similarity"] + relative_names + interaction_names
    return rows, features


def models() -> dict[str, object]:
    return {
        "decision_tree": Pipeline([
            ("impute", SimpleImputer(strategy="median")),
            ("model", DecisionTreeClassifier(
                max_depth=3, min_samples_leaf=4, class_weight="balanced", random_state=42
            )),
        ]),
        "logistic_regression": Pipeline([
            ("impute", SimpleImputer(strategy="median")),
            ("scale", StandardScaler()),
            ("model", LogisticRegression(
                C=0.3, class_weight="balanced", max_iter=3000, random_state=42
            )),
        ]),
        "random_forest": Pipeline([
            ("impute", SimpleImputer(strategy="median")),
            ("model", RandomForestClassifier(
                n_estimators=800, max_depth=5, min_samples_leaf=2,
                max_features=0.6, class_weight="balanced_subsample",
                random_state=42, n_jobs=-1,
            )),
        ]),
        "extra_trees": Pipeline([
            ("impute", SimpleImputer(strategy="median")),
            ("model", ExtraTreesClassifier(
                n_estimators=800, max_depth=6, min_samples_leaf=2,
                max_features=0.7, class_weight="balanced",
                random_state=42, n_jobs=-1,
            )),
        ]),
        "gradient_boosting": Pipeline([
            ("impute", SimpleImputer(strategy="median")),
            ("model", GradientBoostingClassifier(
                n_estimators=100, learning_rate=0.03, max_depth=2,
                min_samples_leaf=3, subsample=0.8, random_state=42,
            )),
        ]),
    }


def oof_probabilities(estimator, x: np.ndarray, y: np.ndarray, groups: np.ndarray) -> np.ndarray:
    probability = np.full(len(y), np.nan)
    for train, test in LeaveOneGroupOut().split(x, y, groups):
        fitted = clone(estimator).fit(x[train], y[train])
        probability[test] = fitted.predict_proba(x[test])[:, 1]
    if np.isnan(probability).any():
        raise RuntimeError("Missing out-of-fold probability")
    return probability


def event_metrics(rows: list[dict], probability: np.ndarray) -> dict:
    by_event: dict[str, list[int]] = defaultdict(list)
    for index, row in enumerate(rows):
        by_event[row["event_id"]].append(index)
    eligible = {event: indexes for event, indexes in by_event.items() if any(rows[i]["label"] for i in indexes)}
    strict_hits = 0
    tie_aware_hits = 0
    margins = []
    selections = {}
    for event, indexes in eligible.items():
        ordered = sorted(indexes, key=lambda i: (-probability[i], str(rows[i]["candidate_as"])))
        chosen = ordered[0]
        maximum = probability[chosen]
        tied = [i for i in indexes if np.isclose(probability[i], maximum)]
        strict_hits += rows[chosen]["label"]
        tie_aware_hits += int(any(rows[i]["label"] for i in tied))
        margins.append(float(maximum - probability[ordered[1]]) if len(ordered) > 1 else 1.0)
        selections[event] = {
            "selected_candidate_as": rows[chosen]["candidate_as"],
            "selected_probability": float(maximum),
            "correct": int(rows[chosen]["label"]),
            "tie_count": len(tied),
        }
    total = len(eligible)
    return {
        "eligible_events": total,
        "top1_accuracy_strict": strict_hits / total,
        "top1_accuracy_tie_aware": tie_aware_hits / total,
        "mean_top1_probability_margin": float(np.mean(margins)),
        "selections": selections,
    }


def binary_metrics(y: np.ndarray, probability: np.ndarray) -> dict:
    prediction = (probability >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, prediction, labels=[0, 1]).ravel()
    return {
        "accuracy": float(accuracy_score(y, prediction)),
        "balanced_accuracy": float(balanced_accuracy_score(y, prediction)),
        "precision": float(precision_score(y, prediction, zero_division=0)),
        "recall": float(recall_score(y, prediction, zero_division=0)),
        "f1": float(f1_score(y, prediction, zero_division=0)),
        "roc_auc": float(roc_auc_score(y, probability)),
        "pr_auc": float(average_precision_score(y, probability)),
        "brier_score": float(brier_score_loss(y, probability)),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--events", type=Path, required=True)
    parser.add_argument("--edges", type=Path, required=True)
    parser.add_argument("--path-differences", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)

    rows = add_topology_features(
        read_rows(args.input), args.events, args.edges, args.path_differences
    )
    rows, relative_features = engineer(rows)
    enhanced_features = relative_features + TOPOLOGY_FEATURES
    no_delta_features = [feature for feature in enhanced_features if not is_delta_related(feature)]
    y = np.asarray([row["label"] for row in rows], dtype=int)
    groups = np.asarray([row["event_id"] for row in rows])
    feature_sets = {
        "base_11": BASE_11,
        "enhanced_relative": relative_features,
        "enhanced_relative_topology": enhanced_features,
        "enhanced_topology_without_delta": no_delta_features,
    }
    warnings.filterwarnings("ignore", category=ConvergenceWarning)

    results: dict[str, dict] = {}
    all_probabilities: dict[str, np.ndarray] = {}
    for set_name, features in feature_sets.items():
        x = np.asarray([[row[name] for name in features] for row in rows], dtype=float)
        results[set_name] = {"feature_count": len(features), "features": features, "models": {}}
        for model_name, estimator in models().items():
            probability = oof_probabilities(estimator, x, y, groups)
            key = f"{set_name}_{model_name}"
            all_probabilities[key] = probability
            results[set_name]["models"][model_name] = {
                "candidate_level": binary_metrics(y, probability),
                "event_level": event_metrics(rows, probability),
            }

    ensemble_members = [
        "enhanced_relative_topology_decision_tree",
        "enhanced_relative_topology_logistic_regression",
        "enhanced_relative_topology_random_forest",
        "enhanced_relative_topology_extra_trees",
        "enhanced_relative_topology_gradient_boosting",
    ]
    ensemble_probability = np.mean([all_probabilities[name] for name in ensemble_members], axis=0)
    all_probabilities["enhanced_relative_topology_equal_weight_ensemble"] = ensemble_probability
    results["enhanced_relative_topology"]["models"]["equal_weight_ensemble"] = {
        "candidate_level": binary_metrics(y, ensemble_probability),
        "event_level": event_metrics(rows, ensemble_probability),
        "members": ensemble_members,
    }

    summary = {
        "evaluation": "leave-one-event-out; event-relative features are label-free within-event transforms",
        "threshold": 0.5,
        "rows": len(rows),
        "events": len(set(groups)),
        "class_counts": dict(Counter(map(str, y))),
        "feature_sets": results,
        "leakage_controls": [
            "Complete events are held out together.",
            "Candidate source is excluded because report/evidence provenance is a direct label proxy.",
            "Relative features use no ground-truth label and are computable for a new event.",
        ],
    }
    (args.output_dir / "metrics_accuracy_improvement.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    prediction_rows = []
    for index, row in enumerate(rows):
        record = {"event_id": row["event_id"], "candidate_as": row["candidate_as"], "label": row["label"]}
        for name, probability in all_probabilities.items():
            record[f"{name}_probability"] = float(probability[index])
            record[f"{name}_prediction"] = int(probability[index] >= 0.5)
        prediction_rows.append(record)
    prediction_fields = list(prediction_rows[0])
    write_csv(args.output_dir / "oof_predictions_accuracy_improvement.csv", prediction_rows, prediction_fields)

    dataset_fields = ["event_id", "candidate_as", "label", "error_kind"] + enhanced_features
    write_csv(args.output_dir / "attribution_candidates_relative_features.csv", rows, dataset_fields)
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
