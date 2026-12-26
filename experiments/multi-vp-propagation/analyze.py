#!/usr/bin/env python3
"""Run the isolated VP-aware Bayesian propagation experiment."""

from __future__ import annotations

import argparse
import ipaddress
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Sequence

from vp_model import (
    Observation,
    deduplicate_samples,
    estimate_edge_anomalies,
    estimate_edges,
    load_json,
    rank_paths,
    read_observations,
    reported_root,
    validate_probabilities,
    vp_quality_summary,
)


def resolve_event_dir(project_root: Path, event_name: str) -> Path:
    event_dir = project_root / "data" / "events" / event_name
    if not event_dir.is_dir():
        raise FileNotFoundError(f"event directory not found: {event_dir}")
    return event_dir


def _network(prefix: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        return None


def _baseline_candidates(
    observation: Observation,
    exact_index: dict[tuple[str, str], list[Observation]],
    by_vp: dict[str, list[Observation]],
) -> list[Observation]:
    exact = exact_index.get((observation.vp_id, observation.prefix), [])
    if exact:
        return exact
    update_network = _network(observation.prefix)
    if update_network is None:
        return []
    candidates: list[Observation] = []
    for baseline in by_vp.get(observation.vp_id, []):
        baseline_network = _network(baseline.prefix)
        if (
            baseline_network is not None
            and baseline_network.version == update_network.version
            and update_network.subnet_of(baseline_network)
        ):
            candidates.append(baseline)
    return candidates


def select_changed_observations(
    after: Sequence[Observation],
    baseline: Sequence[Observation],
    include_unchanged: bool,
) -> tuple[list[Observation], dict[str, int]]:
    exact_index: dict[tuple[str, str], list[Observation]] = defaultdict(list)
    by_vp: dict[str, list[Observation]] = defaultdict(list)
    for observation in baseline:
        exact_index[(observation.vp_id, observation.prefix)].append(observation)
        by_vp[observation.vp_id].append(observation)

    selected: list[Observation] = []
    summary: Counter[str] = Counter()
    for observation in after:
        matches = _baseline_candidates(observation, exact_index, by_vp)
        if not matches:
            summary["missing_baseline"] += 1
            selected.append(observation)
            continue
        if any(match.path == observation.path for match in matches):
            summary["unchanged"] += 1
            if include_unchanged:
                selected.append(observation)
        else:
            summary["changed"] += 1
            selected.append(observation)
    summary["selected"] = len(selected)
    summary["after_total"] = len(after)
    return selected, dict(summary)


def input_files(event_dir: Path) -> tuple[Path, list[Path], bool]:
    experiment_dir = event_dir / "multi_vp"
    experiment_after = experiment_dir / "rib_after_incident.csv"
    if experiment_after.exists():
        baseline = [
            experiment_dir / "rib_history.csv",
            experiment_dir / "rib_before_incident.csv",
        ]
        return experiment_after, baseline, False
    legacy_history = event_dir / "rib_history.csv"
    if not legacy_history.exists():
        legacy_history = event_dir / "history_rib.csv"
    return (
        event_dir / "rib_after_incident.csv",
        [legacy_history, event_dir / "rib_before_incident.csv"],
        True,
    )


def analyze(
    event_dir: Path,
    bucket_seconds: int,
    draws: int,
    seed: int,
    include_unchanged: bool,
    minimum_anomaly_increase: float = 0.05,
) -> dict[str, Any]:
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
    selected, baseline_summary = select_changed_observations(
        after, baseline, include_unchanged
    )
    samples, raw_root_count = deduplicate_samples(
        selected, root, anomaly_type, bucket_seconds
    )
    edges = estimate_edges(samples)
    validate_probabilities(edges)
    edge_anomalies = estimate_edge_anomalies(
        samples,
        baseline,
        edges,
        draws,
        seed + 1,
        minimum_anomaly_increase,
    )
    paths = rank_paths(samples, edges, draws, seed, edge_anomalies)

    collectors = {
        observation.collector or "unknown"
        for observation in selected
    }
    vp_ids = {observation.vp_id for observation in selected}
    warnings: list[str] = []
    if legacy_mode:
        warnings.append(
            "No experimental multi-VP dataset was found; collector identity "
            "was unavailable and peer ASN was used as a degraded VP identity."
        )
    if len(collectors) <= 1:
        warnings.append(
            "Only one collector is represented; collector-level observation "
            "bias cannot be reduced by this run."
        )
    if any(not observation.peer_ip for observation in selected):
        warnings.append(
            "Some peer IP values are missing; sessions sharing collector and "
            "peer ASN may be merged into one VP."
        )
    if len(samples) < 10:
        warnings.append(
            "Fewer than 10 deduplicated root-related samples are available; "
            "posterior intervals should be treated as low-confidence."
        )

    return {
        "experiment": "multi-vp-bayesian-propagation",
        "prefix": root_report.get("prefix"),
        "start_time": root_report.get("start_time"),
        "end_time": root_report.get("end_time"),
        "anomaly_type": anomaly_type,
        "root_as": int(root) if root.isdigit() else root,
        "input": {
            "mode": "legacy_degraded" if legacy_mode else "multi_vp",
            "after_file": str(after_file),
            "baseline_files": [str(path) for path in baseline_files],
            "baseline_matching": baseline_summary,
            "include_unchanged": include_unchanged,
        },
        "data_summary": {
            "collector_count": len(collectors),
            "vp_count": len(vp_ids),
            "raw_selected_observation_count": len(selected),
            "raw_root_related_observation_count": raw_root_count,
            "deduplicated_root_related_sample_count": len(samples),
            "time_bucket_seconds": bucket_seconds,
        },
        "vp_quality": vp_quality_summary(selected, samples),
        "propagation_edge_probabilities": {
            "estimand": (
                "P(edge u->v is observed | the anomalous route is observed "
                "at source AS u)"
            ),
            "prior": "Beta(1, 1)",
            "primary_aggregation": "vp_balanced_activity_weighted",
            "pooled_comparison_included": True,
            "edges": edges,
        },
        "edge_anomaly_probabilities": {
            "estimand": (
                "P(incident edge occurrence rate - same-VP baseline edge "
                "occurrence rate > minimum_probability_increase)"
            ),
            "minimum_probability_increase": minimum_anomaly_increase,
            "draws": draws,
            "seed": seed + 1,
            "edges": edge_anomalies,
        },
        "observed_path_propagation_probabilities": {
            "draws": draws,
            "seed": seed,
            "edge_independence_assumption": (
                "Path draws multiply independently sampled edge posteriors. "
                "Only complete paths present in the observations are ranked."
            ),
            "paths": paths,
        },
        "warnings": warnings,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="VP-aware Bayesian BGP propagation experiment"
    )
    parser.add_argument("--event-name", required=True)
    parser.add_argument("--project-root", default=None)
    parser.add_argument("--bucket-seconds", type=int, default=60)
    parser.add_argument("--draws", type=int, default=20_000)
    parser.add_argument("--seed", type=int, default=20260801)
    parser.add_argument(
        "--minimum-anomaly-increase",
        type=float,
        default=0.05,
        help="Minimum incident-minus-baseline edge-rate increase",
    )
    parser.add_argument("--include-unchanged", action="store_true")
    parser.add_argument("--output", default=None)
    args = parser.parse_args()

    module_dir = Path(__file__).resolve().parent
    project_root = (
        Path(args.project_root).resolve()
        if args.project_root
        else module_dir.parents[1]
    )
    event_dir = resolve_event_dir(project_root, args.event_name)
    output = (
        Path(args.output).resolve()
        if args.output
        else event_dir / "multi_vp" / "propagation_probability_report.json"
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    report = analyze(
        event_dir,
        args.bucket_seconds,
        args.draws,
        args.seed,
        args.include_unchanged,
        args.minimum_anomaly_increase,
    )
    with output.open("w", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
    print(f"Saved VP-aware propagation report to {output}")


if __name__ == "__main__":
    main()
