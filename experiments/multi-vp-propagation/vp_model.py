"""VP-aware Bayesian primitives for the isolated propagation experiment."""

from __future__ import annotations

import csv
import json
import math
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence

import numpy as np
from scipy.stats import beta as beta_distribution


Edge = tuple[str, str]


def as_path(value: Any) -> tuple[str, ...]:
    tokens = str(value or "").replace(",", " ").split()
    collapsed: list[str] = []
    for token in tokens:
        if not collapsed or collapsed[-1] != token:
            collapsed.append(token)
    return tuple(collapsed)


def as_number(value: str) -> int | str:
    return int(value) if value.isdigit() else value


def as_timestamp(value: Any) -> Optional[float]:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


@dataclass(frozen=True)
class Observation:
    timestamp: Optional[float]
    collector: str
    peer_asn: str
    peer_ip: str
    prefix: str
    path: tuple[str, ...]

    @property
    def vp_id(self) -> str:
        collector = self.collector or "legacy"
        peer = self.peer_asn or "unknown"
        return f"{collector}:{peer}:{self.peer_ip or '-'}"


@dataclass(frozen=True)
class PropagationSample:
    observation: Observation
    chain: tuple[str, ...]
    time_bucket: Optional[int]


def read_observations(path: Path, default_collector: str = "") -> list[Observation]:
    if not path.exists():
        return []
    observations: list[Observation] = []
    with path.open("r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            tokens = as_path(row.get("as_path"))
            if not tokens:
                continue
            observations.append(
                Observation(
                    timestamp=as_timestamp(row.get("timestamp")),
                    collector=str(row.get("collector") or default_collector).strip(),
                    peer_asn=str(row.get("peer_asn") or "").strip(),
                    peer_ip=str(row.get("peer_ip") or "").strip(),
                    prefix=str(row.get("prefix") or "").strip(),
                    path=tokens,
                )
            )
    return observations


def load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return value


def reported_root(report: dict[str, Any]) -> tuple[str, str]:
    anomaly_type = str(report.get("anomaly_type") or "other")
    root_cause = report.get("root_cause") or {}
    if anomaly_type == "route_leak":
        value = root_cause.get("leaking_as")
    elif anomaly_type == "prefix_hijack":
        value = root_cause.get("attacker_as", root_cause.get("hijacker_as"))
    else:
        value = None
    if value is None:
        raise ValueError("root cause report does not provide a leaking or hijacker AS")
    return str(value), anomaly_type


def propagation_chain(
    path: Sequence[str], root: str, anomaly_type: str
) -> tuple[str, ...]:
    indexes = [index for index, asn in enumerate(path) if asn == root]
    if not indexes:
        return ()
    root_index = indexes[-1] if anomaly_type == "prefix_hijack" else indexes[0]
    return tuple(reversed(path[: root_index + 1]))


def path_edges(path: Sequence[str]) -> set[Edge]:
    return set(zip(path, path[1:]))


def deduplicate_samples(
    observations: Sequence[Observation],
    root: str,
    anomaly_type: str,
    bucket_seconds: int,
) -> tuple[list[PropagationSample], int]:
    if bucket_seconds <= 0:
        raise ValueError("bucket_seconds must be positive")
    samples: list[PropagationSample] = []
    seen: set[tuple[Any, ...]] = set()
    relevant_count = 0
    for observation in observations:
        chain = propagation_chain(observation.path, root, anomaly_type)
        if not chain:
            continue
        relevant_count += 1
        bucket = (
            int(observation.timestamp // bucket_seconds)
            if observation.timestamp is not None
            else None
        )
        key = (
            observation.vp_id,
            observation.prefix,
            observation.path,
            bucket,
        )
        if key in seen:
            continue
        seen.add(key)
        samples.append(PropagationSample(observation, chain, bucket))
    return samples, relevant_count


def beta_summary(alpha: float, beta: float) -> dict[str, Any]:
    lower, upper = beta_distribution.ppf((0.025, 0.975), alpha, beta)
    return {
        "alpha": round(alpha, 6),
        "beta": round(beta, 6),
        "posterior_mean": round(alpha / (alpha + beta), 6),
        "credible_interval_95": [round(float(lower), 6), round(float(upper), 6)],
    }


def _vp_coverage(samples: Sequence[PropagationSample]) -> dict[str, float]:
    all_buckets = {sample.time_bucket for sample in samples if sample.time_bucket is not None}
    if not all_buckets:
        return {sample.observation.vp_id: 1.0 for sample in samples}
    by_vp: dict[str, set[int]] = defaultdict(set)
    for sample in samples:
        if sample.time_bucket is not None:
            by_vp[sample.observation.vp_id].add(sample.time_bucket)
    return {
        vp: len(buckets) / len(all_buckets)
        for vp, buckets in by_vp.items()
    }


def estimate_edges(samples: Sequence[PropagationSample]) -> list[dict[str, Any]]:
    source_trials: Counter[tuple[str, str]] = Counter()
    edge_successes: Counter[tuple[str, Edge]] = Counter()
    candidate_edges: set[Edge] = set()

    for sample in samples:
        vp = sample.observation.vp_id
        edges = path_edges(sample.chain)
        candidate_edges.update(edges)
        for source in set(sample.chain[:-1]):
            source_trials[(vp, source)] += 1
        for edge in edges:
            edge_successes[(vp, edge)] += 1

    coverage = _vp_coverage(samples)
    results: list[dict[str, Any]] = []
    for edge in sorted(candidate_edges):
        source, target = edge
        vp_rows: list[dict[str, Any]] = []
        pooled_successes = 0
        pooled_trials = 0
        balanced_successes = 0.0
        balanced_failures = 0.0

        relevant_vps = sorted(
            vp for vp, candidate_source in source_trials if candidate_source == source
        )
        for vp in relevant_vps:
            trials = source_trials[(vp, source)]
            successes = edge_successes[(vp, edge)]
            vp_weight = coverage.get(vp, 1.0)
            success_rate = successes / trials
            pooled_successes += successes
            pooled_trials += trials
            balanced_successes += vp_weight * success_rate
            balanced_failures += vp_weight * (1.0 - success_rate)
            vp_rows.append(
                {
                    "vp_id": vp,
                    "successes": successes,
                    "source_exposures": trials,
                    "activity_coverage": round(vp_weight, 6),
                    **beta_summary(1 + successes, 1 + trials - successes),
                }
            )

        pooled = beta_summary(
            1 + pooled_successes, 1 + pooled_trials - pooled_successes
        )
        balanced = beta_summary(
            1 + balanced_successes, 1 + balanced_failures
        )
        results.append(
            {
                "from_as": as_number(source),
                "to_as": as_number(target),
                "vp_support_count": sum(
                    1 for row in vp_rows if row["successes"] > 0
                ),
                "vp_exposure_count": len(vp_rows),
                "pooled": {
                    "successes": pooled_successes,
                    "source_exposures": pooled_trials,
                    **pooled,
                },
                "vp_balanced": {
                    "effective_successes": round(balanced_successes, 6),
                    "effective_failures": round(balanced_failures, 6),
                    **balanced,
                },
                "by_vp": vp_rows,
            }
        )

    return sorted(
        results,
        key=lambda row: (
            -row["vp_balanced"]["posterior_mean"],
            -row["vp_support_count"],
            str(row["from_as"]),
            str(row["to_as"]),
        ),
    )


def _anomaly_comparison(
    incident_alpha: float,
    incident_beta: float,
    baseline_alpha: float,
    baseline_beta: float,
    draws: int,
    minimum_increase: float,
    rng: np.random.Generator,
) -> dict[str, Any]:
    incident_draws = rng.beta(incident_alpha, incident_beta, size=draws)
    baseline_draws = rng.beta(baseline_alpha, baseline_beta, size=draws)
    differences = incident_draws - baseline_draws
    lower, median, upper = np.quantile(differences, (0.025, 0.5, 0.975))
    return {
        "anomaly_probability": round(
            float(np.mean(differences > minimum_increase)), 6
        ),
        "minimum_probability_increase": minimum_increase,
        "probability_increase": {
            "mean": round(float(np.mean(differences)), 6),
            "median": round(float(median), 6),
            "credible_interval_95": [
                round(float(lower), 6),
                round(float(upper), 6),
            ],
        },
        "incident_posterior": beta_summary(incident_alpha, incident_beta),
        "baseline_posterior": beta_summary(baseline_alpha, baseline_beta),
    }


def estimate_edge_anomalies(
    samples: Sequence[PropagationSample],
    baseline_observations: Sequence[Observation],
    propagation_edges: Sequence[dict[str, Any]],
    draws: int,
    seed: int,
    minimum_increase: float = 0.05,
) -> list[dict[str, Any]]:
    """Estimate P(incident edge rate - baseline edge rate > delta).

    Unlike propagation probability, which is conditional on observing the
    edge's source AS, anomaly probability compares edge occurrence rates over
    complete incident and baseline paths from the same VP identities.
    """
    if draws <= 0:
        raise ValueError("draws must be positive")
    if not 0.0 <= minimum_increase < 1.0:
        raise ValueError("minimum_increase must be in [0, 1)")

    incident_by_vp: dict[str, list[set[Edge]]] = defaultdict(list)
    for sample in samples:
        incident_by_vp[sample.observation.vp_id].append(path_edges(sample.chain))

    baseline_by_vp: dict[str, list[set[Edge]]] = defaultdict(list)
    seen_baseline: set[tuple[str, str, tuple[str, ...]]] = set()
    for observation in baseline_observations:
        key = (observation.vp_id, observation.prefix, observation.path)
        if key in seen_baseline:
            continue
        seen_baseline.add(key)
        baseline_by_vp[observation.vp_id].append(
            path_edges(tuple(reversed(observation.path)))
        )

    coverage = _vp_coverage(samples)
    rng = np.random.default_rng(seed)
    results: list[dict[str, Any]] = []
    for propagation_edge in propagation_edges:
        edge = (
            str(propagation_edge["from_as"]),
            str(propagation_edge["to_as"]),
        )
        eligible_vps = sorted(set(incident_by_vp) & set(baseline_by_vp))
        pooled_incident_successes = 0
        pooled_incident_trials = 0
        pooled_baseline_successes = 0
        pooled_baseline_trials = 0
        balanced_incident_successes = 0.0
        balanced_incident_failures = 0.0
        balanced_baseline_successes = 0.0
        balanced_baseline_failures = 0.0

        if not eligible_vps:
            unavailable = {
                "anomaly_probability": None,
                "minimum_probability_increase": minimum_increase,
                "probability_increase": None,
                "incident_posterior": None,
                "baseline_posterior": None,
                "unavailable_reason": "No VP has both incident and baseline paths",
            }
            results.append(
                {
                    "from_as": as_number(edge[0]),
                    "to_as": as_number(edge[1]),
                    "eligible_vp_count": 0,
                    "incident_only_vp_count": len(incident_by_vp),
                    "pooled": unavailable,
                    "vp_balanced": dict(unavailable),
                }
            )
            continue

        for vp in eligible_vps:
            incident_paths = incident_by_vp[vp]
            baseline_paths = baseline_by_vp[vp]
            incident_successes = sum(edge in edges for edges in incident_paths)
            baseline_successes = sum(edge in edges for edges in baseline_paths)
            incident_trials = len(incident_paths)
            baseline_trials = len(baseline_paths)
            weight = coverage.get(vp, 1.0)

            pooled_incident_successes += incident_successes
            pooled_incident_trials += incident_trials
            pooled_baseline_successes += baseline_successes
            pooled_baseline_trials += baseline_trials
            incident_rate = incident_successes / incident_trials
            baseline_rate = baseline_successes / baseline_trials
            balanced_incident_successes += weight * incident_rate
            balanced_incident_failures += weight * (1.0 - incident_rate)
            balanced_baseline_successes += weight * baseline_rate
            balanced_baseline_failures += weight * (1.0 - baseline_rate)

        pooled = _anomaly_comparison(
            1 + pooled_incident_successes,
            1 + pooled_incident_trials - pooled_incident_successes,
            1 + pooled_baseline_successes,
            1 + pooled_baseline_trials - pooled_baseline_successes,
            draws,
            minimum_increase,
            rng,
        )
        balanced = _anomaly_comparison(
            1 + balanced_incident_successes,
            1 + balanced_incident_failures,
            1 + balanced_baseline_successes,
            1 + balanced_baseline_failures,
            draws,
            minimum_increase,
            rng,
        )
        results.append(
            {
                "from_as": as_number(edge[0]),
                "to_as": as_number(edge[1]),
                "eligible_vp_count": len(eligible_vps),
                "incident_only_vp_count": len(
                    set(incident_by_vp) - set(baseline_by_vp)
                ),
                "pooled": pooled,
                "vp_balanced": balanced,
            }
        )

    return sorted(
        results,
        key=lambda row: (
            -(
                row["vp_balanced"]["anomaly_probability"]
                if row["vp_balanced"]["anomaly_probability"] is not None
                else -1.0
            ),
            -(
                row["vp_balanced"]["probability_increase"]["mean"]
                if row["vp_balanced"]["probability_increase"] is not None
                else -1.0
            ),
            str(row["from_as"]),
            str(row["to_as"]),
        ),
    )


def rank_paths(
    samples: Sequence[PropagationSample],
    edges: Sequence[dict[str, Any]],
    draws: int,
    seed: int,
    edge_anomalies: Optional[Sequence[dict[str, Any]]] = None,
) -> list[dict[str, Any]]:
    if draws <= 0:
        raise ValueError("draws must be positive")
    edge_parameters = {
        (str(row["from_as"]), str(row["to_as"])): (
            row["vp_balanced"]["alpha"],
            row["vp_balanced"]["beta"],
            row["vp_balanced"]["posterior_mean"],
        )
        for row in edges
    }
    anomaly_probability = {
        (str(row["from_as"]), str(row["to_as"])): row["vp_balanced"][
            "anomaly_probability"
        ]
        for row in (edge_anomalies or [])
    }
    grouped: dict[tuple[str, ...], list[PropagationSample]] = defaultdict(list)
    for sample in samples:
        if len(sample.chain) >= 2:
            grouped[sample.chain].append(sample)

    rng = np.random.default_rng(seed)
    rankings: list[dict[str, Any]] = []
    for chain, support in grouped.items():
        chain_edges = list(zip(chain, chain[1:]))
        probability_draws = np.ones(draws, dtype=float)
        means: list[float] = []
        for edge in chain_edges:
            alpha, beta, posterior_mean = edge_parameters[edge]
            probability_draws *= rng.beta(alpha, beta, size=draws)
            means.append(posterior_mean)
        lower, median, upper = np.quantile(
            probability_draws, (0.025, 0.5, 0.975)
        )
        weakest_index = min(range(len(means)), key=means.__getitem__)
        rankings.append(
            {
                "propagation_path": [as_number(asn) for asn in chain],
                "observed_sample_count": len(support),
                "vp_support_count": len(
                    {sample.observation.vp_id for sample in support}
                ),
                "prefixes": sorted({sample.observation.prefix for sample in support}),
                "estimated_path_probability": {
                    "mean": round(float(np.mean(probability_draws)), 6),
                    "median": round(float(median), 6),
                    "credible_interval_95": [
                        round(float(lower), 6),
                        round(float(upper), 6),
                    ],
                },
                "weakest_edge": {
                    "from_as": as_number(chain_edges[weakest_index][0]),
                    "to_as": as_number(chain_edges[weakest_index][1]),
                    "posterior_mean": round(means[weakest_index], 6),
                },
                "edges": [
                    {
                        "from_as": as_number(edge[0]),
                        "to_as": as_number(edge[1]),
                        "propagation_probability": round(means[index], 6),
                        "anomaly_probability": anomaly_probability.get(edge),
                    }
                    for index, edge in enumerate(chain_edges)
                ],
            }
        )

    rankings.sort(
        key=lambda row: (
            -row["estimated_path_probability"]["mean"],
            -row["vp_support_count"],
            -row["observed_sample_count"],
            tuple(map(str, row["propagation_path"])),
        )
    )
    for rank, row in enumerate(rankings, start=1):
        row["rank"] = rank
    return rankings


def vp_quality_summary(
    observations: Sequence[Observation],
    samples: Sequence[PropagationSample],
) -> list[dict[str, Any]]:
    raw_counts = Counter(observation.vp_id for observation in observations)
    sample_counts = Counter(sample.observation.vp_id for sample in samples)
    timestamped_counts = Counter(
        observation.vp_id
        for observation in observations
        if observation.timestamp is not None
    )
    collectors: dict[str, str] = {}
    for observation in observations:
        collectors[observation.vp_id] = observation.collector or "legacy"
    coverage = _vp_coverage(samples)
    return [
        {
            "vp_id": vp,
            "collector": collectors[vp],
            "raw_observation_count": raw_counts[vp],
            "deduplicated_root_sample_count": sample_counts[vp],
            "timestamp_coverage": round(
                timestamped_counts[vp] / raw_counts[vp], 6
            ),
            "activity_coverage": round(coverage.get(vp, 0.0), 6),
        }
        for vp in sorted(raw_counts)
    ]


def validate_probabilities(rows: Iterable[dict[str, Any]]) -> None:
    """Raise if a generated posterior contains an invalid probability."""
    for row in rows:
        for key in ("pooled", "vp_balanced"):
            mean = row[key]["posterior_mean"]
            interval = row[key]["credible_interval_95"]
            if not (0.0 <= interval[0] <= mean <= interval[1] <= 1.0):
                raise ValueError(f"invalid posterior probability for {row}")
        if not math.isfinite(row["vp_balanced"]["alpha"]):
            raise ValueError(f"non-finite posterior for {row}")
