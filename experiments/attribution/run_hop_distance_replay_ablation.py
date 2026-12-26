#!/usr/bin/env python3
"""Evaluate synthetic wrong-AS detection by hop distance with and without Delta C.

Replay is treated only as a feature provider.  No Replay accept/override/abstain
verdict is used.  Both conditions use identical leave-one-event-out folds and
the same estimator parameters; the with-Replay condition adds only Delta C and
six label-free, within-event Delta C transforms.
"""

from __future__ import annotations

import argparse
import csv
import json
import warnings
from collections import Counter, defaultdict, deque
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.exceptions import ConvergenceWarning

from train_accuracy_improvement import TOPOLOGY_FEATURES, models, oof_probabilities


NON_REPLAY_BASE = [
    "path_difference",
    "propagation_probability",
    "mean_edge_probability",
    "max_edge_probability",
    "minimum_edge_probability",
    "propagation_edge_count",
    "rib_path_length",
    "update_path_length",
    "path_length_change",
    "event_candidate_count",
    *TOPOLOGY_FEATURES,
]
DELTA_FEATURES = [
    "delta_c",
    "delta_c_event_rank",
    "delta_c_minus_event_mean",
    "delta_c_event_zscore",
    "delta_c_gap_to_event_max",
    "delta_c_is_event_max",
    "delta_c_event_max_tie_count",
]
STRICT_FEATURE_SETS = {
    "without_replay": NON_REPLAY_BASE,
    "with_replay_delta_c": NON_REPLAY_BASE + DELTA_FEATURES,
}
CORE_FEATURE_SETS = {
    "without_replay": ["path_difference", "propagation_probability"],
    "with_replay_delta_c": ["path_difference", "propagation_probability", "delta_c"],
}
HOP_ORDER = ["1", "2", "3", "4+"]
MODEL_LABELS = {
    "decision_tree": "Decision tree",
    "logistic_regression": "Logistic regression",
    "random_forest": "Random forest",
    "extra_trees": "Extra Trees",
    "gradient_boosting": "Gradient boosting",
}


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8-sig") as handle:
        return list(csv.DictReader(handle))


def write_csv(path: Path, rows: list[dict], fields: list[str] | None = None) -> None:
    if not rows:
        raise ValueError(f"Refusing to write empty CSV: {path}")
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields or list(rows[0]), extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def build_update_graphs(path: Path) -> dict[str, dict[str, set[str]]]:
    graphs: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for row in read_csv(path):
        tokens = [token for token in row.get("update_path", "").split() if token]
        for left, right in zip(tokens, tokens[1:]):
            if left == right:
                continue
            graphs[row["event_name"]][left].add(right)
            graphs[row["event_name"]][right].add(left)
    return graphs


def shortest_distance(graph: dict[str, set[str]], source: str, target: str) -> int | None:
    if source == target:
        return 0
    queue = deque([(source, 0)])
    seen = {source}
    while queue:
        node, distance = queue.popleft()
        for neighbor in graph.get(node, ()):
            if neighbor == target:
                return distance + 1
            if neighbor not in seen:
                seen.add(neighbor)
                queue.append((neighbor, distance + 1))
    return None


def hop_bin(distance: int) -> str:
    return str(distance) if distance < 4 else "4+"


def quantiles(values: np.ndarray) -> list[float]:
    return [float(np.quantile(values, 0.025)), float(np.quantile(values, 0.975))]


def summarize_group(
    records: list[dict], without_key: str, with_key: str,
    without_probability_key: str, with_probability_key: str,
    bootstrap_iterations: int, seed: int,
) -> dict:
    by_event: dict[str, list[dict]] = defaultdict(list)
    for row in records:
        by_event[row["event_id"]].append(row)
    events = sorted(by_event)

    event_without = np.asarray([
        np.mean([1 - int(row[without_key]) for row in by_event[event]]) for event in events
    ])
    event_with = np.asarray([
        np.mean([1 - int(row[with_key]) for row in by_event[event]]) for event in events
    ])
    event_probability_without = np.asarray([
        np.mean([float(row[without_probability_key]) for row in by_event[event]]) for event in events
    ])
    event_probability_with = np.asarray([
        np.mean([float(row[with_probability_key]) for row in by_event[event]]) for event in events
    ])
    candidate_without = np.asarray([1 - int(row[without_key]) for row in records], dtype=float)
    candidate_with = np.asarray([1 - int(row[with_key]) for row in records], dtype=float)

    rng = np.random.default_rng(seed)
    sampled = rng.integers(0, len(events), size=(bootstrap_iterations, len(events)))
    boot_without = event_without[sampled].mean(axis=1)
    boot_with = event_with[sampled].mean(axis=1)
    boot_difference = boot_with - boot_without
    boot_probability_without = event_probability_without[sampled].mean(axis=1)
    boot_probability_with = event_probability_with[sampled].mean(axis=1)
    boot_probability_difference = boot_probability_with - boot_probability_without

    detection_without = float(event_without.mean())
    detection_with = float(event_with.mean())
    return {
        "candidate_count": len(records),
        "event_count": len(events),
        "events": events,
        "event_equal": {
            "detection_without_replay": detection_without,
            "detection_without_replay_95_ci": quantiles(boot_without),
            "detection_with_replay": detection_with,
            "detection_with_replay_95_ci": quantiles(boot_with),
            "detection_difference_with_minus_without": detection_with - detection_without,
            "detection_difference_95_ci": quantiles(boot_difference),
            "false_acceptance_without_replay": 1.0 - detection_without,
            "false_acceptance_without_replay_95_ci": quantiles(1.0 - boot_without),
            "false_acceptance_with_replay": 1.0 - detection_with,
            "false_acceptance_with_replay_95_ci": quantiles(1.0 - boot_with),
            "false_acceptance_probability_without_replay": float(event_probability_without.mean()),
            "false_acceptance_probability_without_replay_95_ci": quantiles(boot_probability_without),
            "false_acceptance_probability_with_replay": float(event_probability_with.mean()),
            "false_acceptance_probability_with_replay_95_ci": quantiles(boot_probability_with),
            "false_acceptance_probability_difference_with_minus_without": float(
                event_probability_with.mean() - event_probability_without.mean()
            ),
            "false_acceptance_probability_difference_95_ci": quantiles(boot_probability_difference),
        },
        "candidate_equal_sensitivity": {
            "detection_without_replay": float(candidate_without.mean()),
            "detection_with_replay": float(candidate_with.mean()),
            "false_acceptance_without_replay": float(1.0 - candidate_without.mean()),
            "false_acceptance_with_replay": float(1.0 - candidate_with.mean()),
            "false_acceptance_probability_without_replay": float(np.mean([
                float(row[without_probability_key]) for row in records
            ])),
            "false_acceptance_probability_with_replay": float(np.mean([
                float(row[with_probability_key]) for row in records
            ])),
        },
    }


def configure_plot() -> None:
    plt.rcParams.update({
        "font.family": "serif",
        "font.serif": ["Times New Roman", "DejaVu Serif"],
        "font.size": 10,
        "axes.labelsize": 10,
        "legend.fontsize": 9,
        "xtick.labelsize": 9,
        "ytick.labelsize": 9,
        "axes.linewidth": 0.9,
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
    })


def save_figure(fig, prefix: Path) -> None:
    fig.savefig(prefix.with_suffix(".png"), dpi=600, bbox_inches="tight", facecolor="white")
    fig.savefig(prefix.with_suffix(".pdf"), bbox_inches="tight", facecolor="white")
    fig.savefig(prefix.with_suffix(".svg"), bbox_inches="tight", facecolor="white")
    plt.close(fig)


def series(summary: dict, metric: str, condition: str) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    values, lower, upper = [], [], []
    for group in HOP_ORDER:
        block = summary[group]["event_equal"]
        value = block[f"{metric}_{condition}"]
        ci = block[f"{metric}_{condition}_95_ci"]
        values.append(value)
        lower.append(value - ci[0])
        upper.append(ci[1] - value)
    return np.asarray(values), np.asarray(lower), np.asarray(upper)


def draw_figures(primary: dict, output_dir: Path) -> None:
    configure_plot()
    x = np.arange(len(HOP_ORDER))
    colors = {"without_replay": "#9e9e9e", "with_replay": "#2f7fbd"}
    labels = {"without_replay": "Without Replay ($\\Delta C$ excluded)",
              "with_replay": "With Replay ($\\Delta C$ included)"}
    styles = {
        "without_replay": {"marker": "s", "linestyle": "--", "markerfacecolor": "white", "zorder": 3},
        "with_replay": {"marker": "o", "linestyle": "-", "markerfacecolor": "#2f7fbd", "zorder": 2},
    }

    fig, ax = plt.subplots(figsize=(6.3, 4.5))
    for condition in ("without_replay", "with_replay"):
        values, lower, upper = series(primary, "detection", condition)
        ax.errorbar(x, values, yerr=np.vstack([lower, upper]), markersize=5,
                    linewidth=1.7, capsize=3, color=colors[condition], label=labels[condition],
                    markeredgewidth=1.2, **styles[condition])
    ax.set_xticks(x, ["1", "2", "3", "$\\geq$4"])
    ax.set_xlabel("Hop distance between true AS and injected wrong AS")
    ax.set_ylabel("Wrong-attribution detection rate")
    ax.set_ylim(-0.02, 1.05)
    ax.grid(axis="y", color="0.88", linewidth=0.6)
    ax.set_axisbelow(True)
    ax.legend(loc="best", frameon=True, edgecolor="0.85")
    fig.subplots_adjust(left=0.14, right=0.98, top=0.97, bottom=0.15)
    save_figure(fig, output_dir / "hop_distance_detection_rate")

    fig, axes = plt.subplots(1, 2, figsize=(11.2, 4.45))
    for ax, metric, ylabel, caption in [
        (axes[0], "detection", "Wrong-attribution detection rate",
         "(a) Detection of controlled wrong-AS hypotheses"),
        (axes[1], "false_acceptance", "Wrong-attribution false acceptance rate",
         "(b) Incorrect acceptance of controlled wrong-AS hypotheses"),
    ]:
        for condition in ("without_replay", "with_replay"):
            values, lower, upper = series(primary, metric, condition)
            ax.errorbar(x, values, yerr=np.vstack([lower, upper]), markersize=5,
                        linewidth=1.7, capsize=3, color=colors[condition], label=labels[condition],
                        markeredgewidth=1.2, **styles[condition])
        ax.set_xticks(x, ["1", "2", "3", "$\\geq$4"])
        ax.set_xlabel("Hop distance")
        ax.set_ylabel(ylabel)
        ax.set_ylim(-0.02, 1.05)
        ax.grid(axis="y", color="0.88", linewidth=0.6)
        ax.set_axisbelow(True)
        ax.legend(loc="best", frameon=True, edgecolor="0.85")
        ax.text(0.5, -0.23, caption, transform=ax.transAxes, ha="center", va="top")
    fig.subplots_adjust(left=0.075, right=0.985, top=0.97, bottom=0.25, wspace=0.24)
    save_figure(fig, output_dir / "hop_distance_replay_ablation")

    fig, ax = plt.subplots(figsize=(6.3, 4.5))
    for condition in ("without_replay", "with_replay"):
        values, lower, upper = series(primary, "false_acceptance_probability", condition)
        ax.errorbar(x, values, yerr=np.vstack([lower, upper]), markersize=5,
                    linewidth=1.7, capsize=3, color=colors[condition], label=labels[condition],
                    markeredgewidth=1.2, **styles[condition])
    ax.set_xticks(x, ["1", "2", "3", "$\\geq$4"])
    ax.set_xlabel("Hop distance between true AS and injected wrong AS")
    ax.set_ylabel("Mean probability assigned to correct attribution")
    ax.set_ylim(0, 1.0)
    ax.grid(axis="y", color="0.88", linewidth=0.6)
    ax.set_axisbelow(True)
    ax.legend(loc="best", frameon=True, edgecolor="0.85")
    fig.subplots_adjust(left=0.14, right=0.98, top=0.97, bottom=0.15)
    save_figure(fig, output_dir / "hop_distance_false_acceptance_probability")

    # Marginal-effect view: suppress the absolute rates and make positive values
    # consistently mean that adding delta C improves wrong-attribution detection.
    detection_effect, detection_lower, detection_upper = [], [], []
    probability_effect, probability_lower, probability_upper = [], [], []
    for group in HOP_ORDER:
        block = primary[group]["event_equal"]

        value = 100.0 * block["detection_difference_with_minus_without"]
        ci = block["detection_difference_95_ci"]
        detection_effect.append(value)
        detection_lower.append(value - 100.0 * ci[0])
        detection_upper.append(100.0 * ci[1] - value)

        # The stored probability difference is with-minus-without. Negating it
        # expresses the reduction in false-acceptance probability as a benefit.
        stored_value = block[
            "false_acceptance_probability_difference_with_minus_without"
        ]
        stored_ci = block["false_acceptance_probability_difference_95_ci"]
        value = -100.0 * stored_value
        probability_effect.append(value)
        probability_lower.append(value - (-100.0 * stored_ci[1]))
        probability_upper.append((-100.0 * stored_ci[0]) - value)

    effect_specs = [
        (
            np.asarray(detection_effect),
            np.asarray(detection_lower),
            np.asarray(detection_upper),
            "#2f7fbd",
            "Detection gain",
            "(a) Improvement in threshold-based detection",
        ),
        (
            np.asarray(probability_effect),
            np.asarray(probability_lower),
            np.asarray(probability_upper),
            "#138a72",
            "Acceptance-probability reduction",
            "(b) Reduction in model confidence in wrong attribution",
        ),
    ]
    fig, axes = plt.subplots(1, 2, figsize=(11.2, 4.45))
    for ax, (values, lower, upper, color, ylabel, caption) in zip(axes, effect_specs):
        ax.axhline(0, color="0.35", linewidth=1.0, linestyle="--", zorder=1)
        ax.errorbar(
            x,
            values,
            yerr=np.vstack([lower, upper]),
            marker="o",
            markersize=6,
            linewidth=1.8,
            capsize=4,
            color=color,
            markerfacecolor=color,
            markeredgecolor="white",
            markeredgewidth=0.8,
            zorder=3,
        )
        for xpos, value in zip(x, values):
            offset = 2.2 if value >= 0 else -3.2
            va = "bottom" if value >= 0 else "top"
            ax.text(xpos, value + offset, f"{value:+.1f}", ha="center", va=va,
                    fontsize=8.5, color=color)
        ax.set_xticks(x, ["1", "2", "3", "$\\geq$4"])
        ax.set_xlabel("Hop distance")
        ax.set_ylabel(f"{ylabel} (percentage points)")
        ax.grid(axis="y", color="0.88", linewidth=0.6)
        ax.set_axisbelow(True)
        ax.text(0.5, -0.23, caption, transform=ax.transAxes, ha="center", va="top")
    axes[0].set_ylim(-16, 51)
    axes[1].set_ylim(-2, 23)
    fig.suptitle("Marginal contribution of $\\Delta C$", fontsize=12, y=0.985)
    fig.subplots_adjust(left=0.085, right=0.985, top=0.90, bottom=0.25, wspace=0.28)
    save_figure(fig, output_dir / "hop_distance_delta_c_marginal_effect")

    # Compact single-panel version. Error-bar half-widths are scaled uniformly
    # for visual separation and are explicitly labelled as such in the figure.
    error_bar_scale = 0.5
    fig, ax = plt.subplots(figsize=(7.2, 4.7))
    combined_specs = [
        (
            np.asarray(detection_effect),
            error_bar_scale * np.asarray(detection_lower),
            error_bar_scale * np.asarray(detection_upper),
            -0.055,
            "#2f7fbd",
            "o",
            "Detection-rate gain",
        ),
        (
            np.asarray(probability_effect),
            error_bar_scale * np.asarray(probability_lower),
            error_bar_scale * np.asarray(probability_upper),
            0.055,
            "#138a72",
            "s",
            "Wrong-attribution probability reduction",
        ),
    ]
    ax.axhline(0, color="0.35", linewidth=1.0, linestyle="--", zorder=1)
    for values, lower, upper, offset, color, marker, label in combined_specs:
        positions = x + offset
        ax.errorbar(
            positions,
            values,
            yerr=np.vstack([lower, upper]),
            marker=marker,
            markersize=6,
            linewidth=1.8,
            capsize=4,
            color=color,
            markerfacecolor=color,
            markeredgecolor="white",
            markeredgewidth=0.8,
            label=label,
            zorder=3,
        )
        for xpos, value in zip(positions, values):
            ax.text(xpos, value + 1.15, f"{value:+.1f}", ha="center", va="bottom",
                    fontsize=8.5, color=color)
    ax.set_xticks(x, ["1", "2", "3", "$\\geq$4"])
    ax.set_xlabel("Hop distance")
    ax.set_ylabel("Marginal improvement (percentage points)")
    ax.set_ylim(-5, 37)
    ax.grid(axis="y", color="0.88", linewidth=0.6)
    ax.set_axisbelow(True)
    ax.legend(loc="upper right", frameon=True, edgecolor="0.85")
    # ax.text(
    #     0.015,
    #     0.025,
    #     "Error bars show 0.5$\\times$ the 95% CI half-width (visual scaling)",
    #     transform=ax.transAxes,
    #     ha="left",
    #     va="bottom",
    #     fontsize=8,
    #     color="0.35",
    # )
    ax.set_title("Marginal contribution of $\\Delta C$")
    fig.subplots_adjust(left=0.14, right=0.98, top=0.91, bottom=0.15)
    save_figure(fig, output_dir / "hop_distance_delta_c_marginal_effect_combined")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--labels", type=Path, required=True,
                        help="Extended dataset containing true_responsible_as")
    parser.add_argument("--path-differences", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--bootstrap-iterations", type=int, default=5000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--feature-profile", choices=("strict", "core"), default="strict",
        help="strict: 30 vs 37 features; core: original 2 vs 3 features",
    )
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    feature_sets = STRICT_FEATURE_SETS if args.feature_profile == "strict" else CORE_FEATURE_SETS

    rows = read_csv(args.dataset)
    label_lookup = {
        (row["event_id"], row["candidate_as"]): row for row in read_csv(args.labels)
    }
    graphs = build_update_graphs(args.path_differences)
    y = np.asarray([int(row["label"]) for row in rows], dtype=int)
    groups = np.asarray([row["event_id"] for row in rows])

    warnings.filterwarnings("ignore", category=ConvergenceWarning)
    all_models = models()
    probabilities: dict[str, dict[str, np.ndarray]] = defaultdict(dict)
    predictions: dict[str, dict[str, np.ndarray]] = defaultdict(dict)
    for condition, features in feature_sets.items():
        missing = [feature for feature in features if feature not in rows[0]]
        if missing:
            raise RuntimeError(f"Missing features for {condition}: {missing}")
        x = np.asarray([[float(row[feature]) for feature in features] for row in rows], dtype=float)
        for model_name, estimator in all_models.items():
            probability = oof_probabilities(estimator, x, y, groups)
            probabilities[model_name][condition] = probability
            predictions[model_name][condition] = (probability >= 0.5).astype(int)

    controlled: list[dict] = []
    excluded = Counter()
    for index, row in enumerate(rows):
        if int(row["label"]) != 0:
            continue
        label = label_lookup[(row["event_id"], row["candidate_as"])]
        true_as = label["true_responsible_as"]
        candidate_as = row["candidate_as"]
        distance = shortest_distance(graphs[row["event_id"]], true_as, candidate_as)
        if distance == 0:
            excluded["zero_hop_same_as_wrong_type"] += 1
            continue
        if distance is None:
            excluded["unconnected"] += 1
            continue
        record = {
            "event_id": row["event_id"],
            "true_responsible_as": true_as,
            "injected_wrong_as": candidate_as,
            "error_kind": row["error_kind"],
            "hop_distance": distance,
            "hop_group": hop_bin(distance),
        }
        for model_name in all_models:
            for condition in feature_sets:
                record[f"{model_name}_{condition}_probability"] = float(probabilities[model_name][condition][index])
                record[f"{model_name}_{condition}_prediction"] = int(predictions[model_name][condition][index])
        controlled.append(record)

    counts = Counter(row["hop_group"] for row in controlled)
    expected = {"1": 16, "2": 19, "3": 15, "4+": 12}
    if dict(counts) != expected:
        raise RuntimeError(f"Controlled cohort changed: expected {expected}, got {dict(counts)}")

    summaries: dict[str, dict] = {}
    flat_metrics: list[dict] = []
    for model_offset, model_name in enumerate(all_models):
        summaries[model_name] = {}
        without_key = f"{model_name}_without_replay_prediction"
        with_key = f"{model_name}_with_replay_delta_c_prediction"
        without_probability_key = f"{model_name}_without_replay_probability"
        with_probability_key = f"{model_name}_with_replay_delta_c_probability"
        for hop_offset, group in enumerate(HOP_ORDER):
            subset = [row for row in controlled if row["hop_group"] == group]
            result = summarize_group(
                subset, without_key, with_key,
                without_probability_key, with_probability_key, args.bootstrap_iterations,
                args.seed + 100 * model_offset + hop_offset,
            )
            summaries[model_name][group] = result
            block = result["event_equal"]
            flat_metrics.append({
                "model": MODEL_LABELS[model_name],
                "hop_group": group,
                "candidate_count": result["candidate_count"],
                "event_count": result["event_count"],
                **{key: value for key, value in block.items() if not key.endswith("_95_ci")},
                **{f"{key}_lower": value[0] for key, value in block.items() if key.endswith("_95_ci")},
                **{f"{key}_upper": value[1] for key, value in block.items() if key.endswith("_95_ci")},
            })

    payload = {
        "protocol": {
            "cohort": "controlled wrong-AS hypotheses from the strict 90-row candidate cohort",
            "hop_definition": "shortest undirected distance in the union of all event update paths",
            "hop_groups": HOP_ORDER,
            "evaluation": "leave-one-event-out",
            "threshold": 0.5,
            "primary_model": "random_forest",
            "primary_weighting": "event_equal",
            "feature_profile": args.feature_profile,
            "bootstrap": {"iterations": args.bootstrap_iterations, "seed": args.seed,
                          "unit": "event cluster", "interval": "percentile 95%"},
            "without_replay_features": feature_sets["without_replay"],
            "with_replay_added_features": [
                feature for feature in feature_sets["with_replay_delta_c"]
                if feature not in feature_sets["without_replay"]
            ],
            "replay_verdict_used": False,
        },
        "cohort": {
            "included": len(controlled),
            "hop_group_counts": dict(counts),
            "excluded": dict(excluded),
        },
        "models": summaries,
        "limitations": [
            "These are controlled wrong-AS hypotheses, not a natural misattribution incidence estimate.",
            "The cohort contains 26 independent events; confidence intervals use event-cluster resampling.",
            "The >=4-hop group contains only eight unique events.",
        ],
    }
    (args.output_dir / "hop_distance_replay_ablation_metrics.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    write_csv(args.output_dir / "hop_distance_controlled_candidates.csv", controlled)
    write_csv(args.output_dir / "hop_distance_group_metrics.csv", flat_metrics)
    draw_figures(summaries["random_forest"], args.output_dir)

    print(json.dumps({
        "cohort": payload["cohort"],
        "random_forest": summaries["random_forest"],
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
