#!/usr/bin/env python3
"""Create publication figures for the enhanced models and Delta-C ablation."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import roc_auc_score, roc_curve


MODEL_LABELS = {
    "decision_tree": "Decision tree",
    "logistic_regression": "Logistic regression",
    "random_forest": "Random forest",
    "extra_trees": "Extra Trees",
    "gradient_boosting": "Gradient boosting",
}
ROC_MODELS = [
    ("Logistic regression", "enhanced_relative_topology_logistic_regression_probability", "#2f7fbd"),
    ("Random forest", "enhanced_relative_topology_random_forest_probability", "#2ca25f"),
    ("Gradient boosting", "enhanced_relative_topology_gradient_boosting_probability", "#d95f4f"),
]


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8-sig") as handle:
        return list(csv.DictReader(handle))


def configure_style() -> None:
    plt.rcParams.update({
        "font.family": "serif",
        "font.serif": ["Times New Roman", "DejaVu Serif"],
        "font.size": 26,
        "axes.labelsize": 26,
        "legend.fontsize": 20,
        "xtick.labelsize": 22,
        "ytick.labelsize": 22,
        "axes.linewidth": 0.9,
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
    })


def save_all(fig, prefix: Path) -> None:
    prefix.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(prefix.with_suffix(".png"), dpi=600, bbox_inches="tight", facecolor="white")
    fig.savefig(prefix.with_suffix(".pdf"), bbox_inches="tight", facecolor="white")
    fig.savefig(prefix.with_suffix(".svg"), bbox_inches="tight", facecolor="white")
    plt.close(fig)


HOP_ORDER = ["1", "2", "3", "4+"]


def draw_roc_and_hop(dataset: list[dict], predictions: list[dict], prefix: Path, hop_metrics: Path) -> None:
    y = np.asarray([int(row["label"]) for row in dataset])
    hop = json.loads(hop_metrics.read_text(encoding="utf-8"))["models"]["random_forest"]
    x = np.arange(len(HOP_ORDER))
    detection_effect, detection_lower, detection_upper = [], [], []
    probability_effect, probability_lower, probability_upper = [], [], []
    for group in HOP_ORDER:
        block = hop[group]["event_equal"]
        value = 100.0 * block["detection_difference_with_minus_without"]
        ci = block["detection_difference_95_ci"]
        detection_effect.append(value)
        detection_lower.append(value - 100.0 * ci[0])
        detection_upper.append(100.0 * ci[1] - value)

        stored_value = block["false_acceptance_probability_difference_with_minus_without"]
        stored_ci = block["false_acceptance_probability_difference_95_ci"]
        value = -100.0 * stored_value
        probability_effect.append(value)
        probability_lower.append(value - (-100.0 * stored_ci[1]))
        probability_upper.append((-100.0 * stored_ci[0]) - value)

    fig, axes = plt.subplots(1, 2, figsize=(12.6, 5.7))
    ax = axes[0]
    ax.plot([0, 1], [0, 1], linestyle="--", color="0.60", linewidth=1.1, label="Chance")
    for name, column, color in ROC_MODELS:
        probability = np.asarray([float(row[column]) for row in predictions])
        fpr, tpr, _ = roc_curve(y, probability)
        auc = roc_auc_score(y, probability)
        ax.plot(fpr, tpr, color=color, linewidth=1.7, label=f"{name} (AUC = {auc:.3f})")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1.01)
    ax.set_xlabel("False positive rate")
    ax.set_ylabel("True positive rate")
    ax.grid(axis="y", color="0.88", linewidth=0.6)
    ax.set_axisbelow(True)
    ax.legend(
        loc="lower right", frameon=True, edgecolor="0.85", fancybox=False,
        fontsize=15, handlelength=1.5, labelspacing=0.25, borderpad=0.35,
    )

    ax = axes[1]
    combined_specs = [
        (np.asarray(detection_effect), 0.25 * np.asarray(detection_lower),
         0.25 * np.asarray(detection_upper), -0.055, "#2f7fbd", "o", "Accuracy gain"),
        (np.asarray(probability_effect), 0.5 * np.asarray(probability_lower),
         0.5 * np.asarray(probability_upper), 0.055, "#138a72", "s",
         "Probability reduction"),
    ]
    ax.axhline(0, color="0.35", linewidth=1.0, linestyle="--", zorder=1)
    for values, lower, upper, offset, color, marker, label in combined_specs:
        ax.errorbar(
            x + offset, values, yerr=np.vstack([lower, upper]), marker=marker, markersize=9,
            linewidth=1.8, capsize=4, color=color, markerfacecolor=color, markeredgecolor="white",
            markeredgewidth=0.8, label=label, zorder=3,
        )
    ax.set_xticks(x, ["1", "2", "3", "$\\geq$4"])
    ax.set_xlabel("Hop distance")
    ax.set_ylabel("Marginal improvement(%)")
    ax.set_ylim(-5, 37)
    ax.grid(axis="y", color="0.88", linewidth=0.6)
    ax.set_axisbelow(True)
    ax.legend(loc="upper right", frameon=True, edgecolor="0.85")

    fig.subplots_adjust(left=0.10, right=0.985, top=0.97, bottom=0.22, wspace=0.32)
    for panel, caption in (
        (axes[0], "(a) ROC curves"),
        (axes[1], "(b) Marginal contribution of $\\Delta C$"),
    ):
        box = panel.get_position()
        fig.text((box.x0 + box.x1) / 2, 0.02, caption, ha="center", fontsize=24)
    save_all(fig, prefix)


def draw_delta_ablation(metrics: dict, prefix: Path, summary_path: Path) -> None:
    model_names = ["decision_tree", "logistic_regression", "random_forest", "extra_trees", "gradient_boosting"]
    with_delta = metrics["feature_sets"]["enhanced_relative_topology"]["models"]
    without_delta = metrics["feature_sets"]["enhanced_topology_without_delta"]["models"]
    candidate_with = [with_delta[name]["candidate_level"]["accuracy"] for name in model_names]
    candidate_without = [without_delta[name]["candidate_level"]["accuracy"] for name in model_names]
    top1_with = [with_delta[name]["event_level"]["top1_accuracy_strict"] for name in model_names]
    top1_without = [without_delta[name]["event_level"]["top1_accuracy_strict"] for name in model_names]

    with summary_path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow(["model", "candidate_accuracy_with_delta", "candidate_accuracy_without_delta",
                         "candidate_accuracy_difference", "event_top1_with_delta", "event_top1_without_delta",
                         "event_top1_difference"])
        for i, name in enumerate(model_names):
            writer.writerow([MODEL_LABELS[name], candidate_with[i], candidate_without[i],
                             candidate_with[i] - candidate_without[i], top1_with[i], top1_without[i],
                             top1_with[i] - top1_without[i]])

    fig, axes = plt.subplots(1, 2, figsize=(11.2, 4.5))
    x = np.arange(len(model_names))
    width = 0.36
    labels = [MODEL_LABELS[name] for name in model_names]
    panels = [
        (axes[0], candidate_with, candidate_without, "Candidate-level accuracy", "Accuracy"),
        (axes[1], top1_with, top1_without, "Event-level Top-1 accuracy", "Top-1 accuracy"),
    ]
    for ax, values_with, values_without, title, ylabel in panels:
        bars_without = ax.bar(x - width / 2, values_without, width, color="#9e9e9e",
                              label="Without $\\Delta C$-related features")
        bars_with = ax.bar(x + width / 2, values_with, width, color="#2f7fbd",
                           label="With $\\Delta C$-related features")
        ax.set_ylim(0.70, 1.055)
        ax.set_ylabel(ylabel)
        ax.set_title(title, fontsize=11)
        ax.set_xticks(x)
        ax.set_xticklabels(labels, rotation=22, ha="right")
        ax.grid(axis="y", color="0.88", linewidth=0.6)
        ax.set_axisbelow(True)
        for bars in (bars_without, bars_with):
            for bar in bars:
                ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.004,
                        f"{bar.get_height():.3f}", ha="center", va="bottom", fontsize=10, rotation=90)
    axes[0].legend(loc="lower left", frameon=True, edgecolor="0.85")
    fig.subplots_adjust(left=0.075, right=0.985, top=0.90, bottom=0.25, wspace=0.22)
    fig.text(0.275, 0.055, "(a) Binary classification accuracy on 90 candidates", ha="center")
    fig.text(0.745, 0.055, "(b) Top-ranked attribution accuracy on 25 eligible events", ha="center")
    save_all(fig, prefix)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--predictions", type=Path, required=True)
    parser.add_argument("--hop-metrics", type=Path, required=True)
    parser.add_argument("--figure-dir", type=Path, required=True)
    args = parser.parse_args()
    configure_style()
    dataset = read_csv(args.dataset)
    predictions = read_csv(args.predictions)
    if len(dataset) != len(predictions):
        raise SystemExit("Dataset and prediction row counts differ")
    args.figure_dir.mkdir(parents=True, exist_ok=True)
    draw_roc_and_hop(dataset, predictions, args.figure_dir / "classification_pca_roc_improved", args.hop_metrics)


if __name__ == "__main__":
    main()
