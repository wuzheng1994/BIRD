#!/usr/bin/env python3
"""Leave-one-VP-out comparison of four propagation probability estimators."""

from __future__ import annotations

import argparse
import json
import math
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Optional, Sequence

import numpy as np
from scipy.stats import beta as beta_distribution
from scipy.stats import betabinom, wilcoxon

from analyze import input_files, select_changed_observations
from vp_model import (
    Edge,
    PropagationSample,
    deduplicate_samples,
    estimate_edges,
    load_json,
    path_edges,
    read_observations,
    reported_root,
)


METHODS = ("single_vp", "pooled", "vp_balanced", "count_mle")
Prediction = tuple[float, float, float, Optional[float], Optional[float]]


def posterior_lookup(
    samples: Sequence[PropagationSample], method: str
) -> dict[Edge, Prediction]:
    lookup: dict[Edge, Prediction] = {}
    for row in estimate_edges(samples):
        posterior = row[method]
        lower, upper = posterior["credible_interval_95"]
        edge = (str(row["from_as"]), str(row["to_as"]))
        lookup[edge] = (
            posterior["posterior_mean"],
            lower,
            upper,
            posterior["alpha"],
            posterior["beta"],
        )
    return lookup


def count_mle_lookup(samples: Sequence[PropagationSample]) -> dict[Edge, Prediction]:
    """Pooled success-rate estimator without Beta smoothing.

    An unseen or zero-exposure edge falls back to the evaluation prior. The
    estimator is a point prediction, so it has no Beta-Binomial interval.
    """
    lookup: dict[Edge, Prediction] = {}
    for row in estimate_edges(samples):
        successes = row["pooled"]["successes"]
        trials = row["pooled"]["source_exposures"]
        probability = successes / trials if trials else 0.5
        edge = (str(row["from_as"]), str(row["to_as"]))
        lookup[edge] = (probability, probability, probability, None, None)
    return lookup


def prior_prediction() -> Prediction:
    lower, upper = beta_distribution.ppf((0.025, 0.975), 1, 1)
    return 0.5, float(lower), float(upper), 1.0, 1.0


def choose_single_vp(samples: Sequence[PropagationSample]) -> str:
    counts = Counter(sample.observation.vp_id for sample in samples)
    if not counts:
        raise ValueError("no training VP is available")
    return min(counts, key=lambda vp: (-counts[vp], vp))


def candidate_edges(samples: Sequence[PropagationSample]) -> set[Edge]:
    return {edge for sample in samples for edge in path_edges(sample.chain)}


def evaluate_predictions(
    test_samples: Sequence[PropagationSample],
    candidates: set[Edge],
    predictions: dict[Edge, Prediction],
    top_k: int,
) -> dict[str, Any] | None:
    outcomes: list[tuple[Edge, int]] = []
    by_edge: dict[Edge, list[int]] = defaultdict(list)
    for sample in test_samples:
        observed_edges = path_edges(sample.chain)
        sources = set(sample.chain[:-1])
        for edge in candidates:
            if edge[0] not in sources:
                continue
            outcome = int(edge in observed_edges)
            outcomes.append((edge, outcome))
            by_edge[edge].append(outcome)
    if not outcomes:
        return None

    epsilon = 1e-12
    brier_values: list[float] = []
    log_losses: list[float] = []
    for edge, outcome in outcomes:
        probability = predictions.get(edge, prior_prediction())[0]
        probability = min(max(probability, epsilon), 1.0 - epsilon)
        brier_values.append((probability - outcome) ** 2)
        log_losses.append(
            -(outcome * math.log(probability) + (1 - outcome) * math.log(1 - probability))
        )

    covered = 0
    eligible = 0
    for edge, edge_outcomes in by_edge.items():
        successes = sum(edge_outcomes)
        trials = len(edge_outcomes)
        _, _, _, alpha, beta = predictions.get(edge, prior_prediction())
        if alpha is None or beta is None:
            continue
        eligible += 1
        lower, upper = betabinom.ppf((0.025, 0.975), trials, alpha, beta)
        covered += int(lower <= successes <= upper)
    coverage = covered / eligible if eligible else None

    positive_edges = {
        edge for edge, edge_outcomes in by_edge.items() if any(edge_outcomes)
    }
    ranked = sorted(
        candidates,
        key=lambda edge: (-predictions.get(edge, prior_prediction())[0], edge),
    )
    selected = set(ranked[: min(top_k, len(ranked))])
    top_k_recall = (
        len(selected & positive_edges) / len(positive_edges)
        if positive_edges
        else None
    )
    return {
        "test_instance_count": len(outcomes),
        "tested_edge_count": len(by_edge),
        "brier_score": sum(brier_values) / len(brier_values),
        "log_loss": sum(log_losses) / len(log_losses),
        "posterior_predictive_coverage": coverage,
        "coverage_error_from_95": (
            abs(coverage - 0.95) if coverage is not None else None
        ),
        "top_k": min(top_k, len(ranked)),
        "top_k_edge_recall": top_k_recall,
    }


def evaluate_event(
    event_dir: Path,
    bucket_seconds: int,
    min_vps: int,
    top_k: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    root_report = load_json(event_dir / "root_cause_report.json")
    root, anomaly_type = reported_root(root_report)
    after_file, baseline_files, legacy_mode = input_files(event_dir)
    default_collector = "legacy" if legacy_mode else ""
    after = read_observations(after_file, default_collector)
    baseline = [
        observation
        for path in baseline_files
        for observation in read_observations(path, default_collector)
    ]
    selected, matching = select_changed_observations(after, baseline, False)
    samples, raw_root_count = deduplicate_samples(
        selected, root, anomaly_type, bucket_seconds
    )
    by_vp: dict[str, list[PropagationSample]] = defaultdict(list)
    for sample in samples:
        by_vp[sample.observation.vp_id].append(sample)
    if len(by_vp) < min_vps:
        raise ValueError(f"only {len(by_vp)} eligible VP(s)")

    folds: list[dict[str, Any]] = []
    for held_out_vp in sorted(by_vp):
        test_samples = by_vp[held_out_vp]
        train_samples = [
            sample
            for vp, vp_samples in by_vp.items()
            if vp != held_out_vp
            for sample in vp_samples
        ]
        candidates = candidate_edges(train_samples)
        if not candidates:
            continue
        selected_single_vp = choose_single_vp(train_samples)
        single_samples = [
            sample
            for sample in train_samples
            if sample.observation.vp_id == selected_single_vp
        ]
        predictions = {
            "single_vp": posterior_lookup(single_samples, "vp_balanced"),
            "pooled": posterior_lookup(train_samples, "pooled"),
            "vp_balanced": posterior_lookup(train_samples, "vp_balanced"),
            "count_mle": count_mle_lookup(train_samples),
        }
        for method in METHODS:
            metrics = evaluate_predictions(
                test_samples, candidates, predictions[method], top_k
            )
            if metrics is None:
                continue
            folds.append(
                {
                    "event_name": event_dir.name,
                    "held_out_vp": held_out_vp,
                    "method": method,
                    "single_training_vp": (
                        selected_single_vp if method == "single_vp" else None
                    ),
                    **metrics,
                }
            )
    return folds, {
        "event_name": event_dir.name,
        "anomaly_type": anomaly_type,
        "root_as": int(root) if root.isdigit() else root,
        "input_mode": "legacy_degraded" if legacy_mode else "multi_vp",
        "vp_count": len(by_vp),
        "sample_count": len(samples),
        "raw_root_observation_count": raw_root_count,
        "baseline_matching": matching,
        "fold_count": len({row["held_out_vp"] for row in folds}),
    }


def bootstrap_mean_interval(
    values: Sequence[float], rng: np.random.Generator, draws: int = 10_000
) -> list[float]:
    array = np.asarray(values, dtype=float)
    if len(array) == 1:
        return [float(array[0]), float(array[0])]
    indexes = rng.integers(0, len(array), size=(draws, len(array)))
    means = array[indexes].mean(axis=1)
    lower, upper = np.quantile(means, (0.025, 0.975))
    return [float(lower), float(upper)]


def aggregate_results(
    folds: Sequence[dict[str, Any]], seed: int
) -> dict[str, Any]:
    metric_names = (
        "brier_score",
        "log_loss",
        "posterior_predictive_coverage",
        "coverage_error_from_95",
        "top_k_edge_recall",
    )
    rng = np.random.default_rng(seed)
    by_method: dict[str, dict[str, Any]] = {}
    for method in METHODS:
        method_rows = [row for row in folds if row["method"] == method]
        metrics: dict[str, Any] = {}
        for metric in metric_names:
            values = [
                float(row[metric])
                for row in method_rows
                if row.get(metric) is not None
            ]
            metrics[metric] = {
                "mean": float(np.mean(values)) if values else None,
                "median": float(np.median(values)) if values else None,
                "bootstrap_mean_ci_95": (
                    bootstrap_mean_interval(values, rng) if values else None
                ),
                "sample_count": len(values),
            }
        by_method[method] = metrics

    event_names = sorted({row["event_name"] for row in folds})
    event_method_rows: list[dict[str, Any]] = []
    for event_name in event_names:
        for method in METHODS:
            matching = [
                row
                for row in folds
                if row["event_name"] == event_name and row["method"] == method
            ]
            if not matching:
                continue
            event_method_rows.append(
                {
                    "event_name": event_name,
                    "method": method,
                    **{
                        metric: (
                            float(
                                np.mean(
                                    [
                                        row[metric]
                                        for row in matching
                                        if row.get(metric) is not None
                                    ]
                                )
                            )
                            if any(row.get(metric) is not None for row in matching)
                            else None
                        )
                        for metric in metric_names
                    },
                }
            )

    by_method_event_macro: dict[str, dict[str, Any]] = {}
    for method in METHODS:
        method_rows = [
            row for row in event_method_rows if row["method"] == method
        ]
        metrics: dict[str, Any] = {}
        for metric in metric_names:
            values = [
                float(row[metric])
                for row in method_rows
                if row.get(metric) is not None
            ]
            metrics[metric] = {
                "mean": float(np.mean(values)) if values else None,
                "median": float(np.median(values)) if values else None,
                "bootstrap_mean_ci_95": (
                    bootstrap_mean_interval(values, rng) if values else None
                ),
                "event_count": len(values),
            }
        by_method_event_macro[method] = metrics

    paired_tests: list[dict[str, Any]] = []
    event_index = {
        (row["event_name"], row["method"]): row for row in event_method_rows
    }
    tests = (
        ("brier_score", "less"),
        ("log_loss", "less"),
        ("coverage_error_from_95", "less"),
        ("top_k_edge_recall", "greater"),
    )
    for baseline in ("single_vp", "pooled", "count_mle"):
        for metric, alternative in tests:
            proposed_values: list[float] = []
            baseline_values: list[float] = []
            for event_name in event_names:
                proposed = event_index.get((event_name, "vp_balanced"))
                comparison = event_index.get((event_name, baseline))
                if (
                    proposed is None
                    or comparison is None
                    or proposed.get(metric) is None
                    or comparison.get(metric) is None
                ):
                    continue
                proposed_values.append(float(proposed[metric]))
                baseline_values.append(float(comparison[metric]))
            differences = np.asarray(proposed_values) - np.asarray(baseline_values)
            if len(differences) == 0:
                statistic, p_value = None, None
            elif np.allclose(differences, 0):
                statistic, p_value = 0.0, 1.0
            else:
                result = wilcoxon(
                    proposed_values,
                    baseline_values,
                    alternative=alternative,
                    zero_method="zsplit",
                )
                statistic, p_value = float(result.statistic), float(result.pvalue)
            favorable = (
                differences < 0 if alternative == "less" else differences > 0
            )
            paired_tests.append(
                {
                    "proposed": "vp_balanced",
                    "baseline": baseline,
                    "metric": metric,
                    "pairing_unit": "event_macro_average",
                    "alternative": alternative,
                    "pair_count": len(differences),
                    "mean_difference": (
                        float(np.mean(differences)) if len(differences) else None
                    ),
                    "favorable_pair_rate": (
                        float(np.mean(favorable)) if len(differences) else None
                    ),
                    "wilcoxon_statistic": statistic,
                    "p_value": p_value,
                }
            )
    return {
        "by_method_fold_macro": by_method,
        "by_method_event_macro": by_method_event_macro,
        "paired_wilcoxon_tests": paired_tests,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Compare single, pooled, VP-balanced and count-MLE models"
    )
    parser.add_argument("--project-root", default=None)
    parser.add_argument(
        "--events",
        nargs="+",
        default=["all"],
        help="Event names, or 'all' for every event with a root cause report",
    )
    parser.add_argument("--bucket-seconds", type=int, default=60)
    parser.add_argument("--min-vps", type=int, default=3)
    parser.add_argument("--top-k", type=int, default=10)
    parser.add_argument("--seed", type=int, default=20260801)
    parser.add_argument("--output", default=None)
    args = parser.parse_args()

    module_dir = Path(__file__).resolve().parent
    project_root = (
        Path(args.project_root).resolve()
        if args.project_root
        else module_dir.parents[1]
    )
    events_root = project_root / "data" / "events"
    event_dirs = (
        sorted(path.parent for path in events_root.glob("*/root_cause_report.json"))
        if args.events == ["all"]
        else [events_root / event_name for event_name in args.events]
    )

    folds: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    for event_dir in event_dirs:
        try:
            event_folds, summary = evaluate_event(
                event_dir, args.bucket_seconds, args.min_vps, args.top_k
            )
            if not event_folds:
                raise ValueError("no evaluable leave-one-VP-out folds")
            folds.extend(event_folds)
            events.append(summary)
        except (FileNotFoundError, ValueError, KeyError) as error:
            skipped.append({"event_name": event_dir.name, "reason": str(error)})

    report = {
        "experiment": "leave-one-vp-out-model-comparison",
        "methods": {
            "single_vp": "Highest-sample-count training VP in each fold",
            "pooled": "All training observations treated as exchangeable",
            "vp_balanced": "Per-VP rates weighted by active time-bucket coverage",
            "count_mle": "Pooled y/n success rate without Beta smoothing",
        },
        "configuration": {
            "bucket_seconds": args.bucket_seconds,
            "minimum_vps": args.min_vps,
            "top_k": args.top_k,
            "bootstrap_seed": args.seed,
        },
        "dataset_summary": {
            "evaluated_event_count": len(events),
            "skipped_event_count": len(skipped),
            "evaluated_fold_count": len(
                {(row["event_name"], row["held_out_vp"]) for row in folds}
            ),
            "all_inputs_legacy_degraded": all(
                event["input_mode"] == "legacy_degraded" for event in events
            ),
        },
        "aggregate": aggregate_results(folds, args.seed),
        "events": events,
        "skipped_events": skipped,
        "fold_results": folds,
        "limitations": [
            "Legacy inputs identify VPs by peer ASN because collector and peer IP are absent.",
            "Leave-one-VP-out measures predictive generalization to observed peers, not physical Internet-wide propagation truth.",
            "Edge outcomes from the same event may remain correlated despite time-bucket deduplication.",
        ],
    }
    output = (
        Path(args.output).resolve()
        if args.output
        else module_dir / "evaluation_results.json"
    )
    with output.open("w", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
    print(
        f"Evaluated {report['dataset_summary']['evaluated_event_count']} events "
        f"and {report['dataset_summary']['evaluated_fold_count']} folds"
    )
    print(f"Saved comparison report to {output}")


if __name__ == "__main__":
    main()
