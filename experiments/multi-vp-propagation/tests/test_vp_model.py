from __future__ import annotations

import sys
import unittest
from pathlib import Path


MODULE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MODULE_DIR))

from vp_model import (  # noqa: E402
    Observation,
    as_path,
    beta_summary,
    deduplicate_samples,
    estimate_edge_anomalies,
    estimate_edges,
    propagation_chain,
    rank_paths,
)


def observation(
    path: str,
    *,
    collector: str = "rrc00",
    peer_asn: str = "65000",
    peer_ip: str = "192.0.2.1",
    timestamp: float | None = 120.0,
    prefix: str = "203.0.113.0/24",
) -> Observation:
    return Observation(
        timestamp=timestamp,
        collector=collector,
        peer_asn=peer_asn,
        peer_ip=peer_ip,
        prefix=prefix,
        path=as_path(path),
    )


class PathNormalizationTests(unittest.TestCase):
    def test_collapses_only_consecutive_prepends(self) -> None:
        self.assertEqual(as_path("1 1 2 1"), ("1", "2", "1"))

    def test_root_direction_for_route_leak_and_hijack(self) -> None:
        path = ("10", "20", "30", "20", "40")
        self.assertEqual(
            propagation_chain(path, "20", "route_leak"), ("20", "10")
        )
        self.assertEqual(
            propagation_chain(path, "20", "prefix_hijack"),
            ("20", "30", "20", "10"),
        )
        self.assertEqual(propagation_chain(path, "99", "route_leak"), ())


class DeduplicationTests(unittest.TestCase):
    def test_deduplicates_within_vp_bucket_but_preserves_other_vp(self) -> None:
        rows = [
            observation("30 20", timestamp=120),
            observation("30 20", timestamp=150),
            observation(
                "30 20",
                collector="rrc01",
                peer_ip="192.0.2.2",
                timestamp=150,
            ),
        ]
        samples, raw_count = deduplicate_samples(rows, "20", "route_leak", 60)
        self.assertEqual(raw_count, 3)
        self.assertEqual(len(samples), 2)

    def test_missing_peer_ip_has_stable_vp_identity(self) -> None:
        row = observation("30 20", peer_ip="")
        self.assertEqual(row.vp_id, "rrc00:65000:-")


class PosteriorTests(unittest.TestCase):
    def test_conflicting_vps_produce_balanced_edge_probability(self) -> None:
        rows = [
            observation("30 20", collector="rrc00", peer_ip="192.0.2.1"),
            observation("40 20", collector="rrc01", peer_ip="192.0.2.2"),
        ]
        samples, _ = deduplicate_samples(rows, "20", "route_leak", 60)
        edges = estimate_edges(samples)
        edge = next(
            row
            for row in edges
            if row["from_as"] == 20 and row["to_as"] == 30
        )
        self.assertEqual(edge["vp_support_count"], 1)
        self.assertEqual(edge["vp_exposure_count"], 2)
        self.assertAlmostEqual(edge["vp_balanced"]["posterior_mean"], 0.5)

    def test_low_sample_interval_contains_mean(self) -> None:
        summary = beta_summary(2, 1)
        lower, upper = summary["credible_interval_95"]
        self.assertLess(lower, summary["posterior_mean"])
        self.assertGreater(upper, summary["posterior_mean"])
        self.assertGreater(upper - lower, 0.5)

    def test_single_hop_path_is_ignored_by_ranking(self) -> None:
        rows = [observation("20")]
        samples, _ = deduplicate_samples(rows, "20", "route_leak", 60)
        self.assertEqual(rank_paths(samples, [], 100, 7), [])

    def test_monte_carlo_is_reproducible(self) -> None:
        rows = [
            observation("40 30 20", collector="rrc00", peer_ip="192.0.2.1"),
            observation(
                "40 30 20",
                collector="rrc01",
                peer_ip="192.0.2.2",
                timestamp=180,
            ),
        ]
        samples, _ = deduplicate_samples(rows, "20", "route_leak", 60)
        edges = estimate_edges(samples)
        first = rank_paths(samples, edges, 1_000, 123)
        second = rank_paths(samples, edges, 1_000, 123)
        self.assertEqual(first, second)
        probability = first[0]["estimated_path_probability"]
        self.assertLessEqual(
            probability["credible_interval_95"][0], probability["mean"]
        )
        self.assertGreaterEqual(
            probability["credible_interval_95"][1], probability["mean"]
        )

    def test_edge_anomaly_compares_incident_with_same_vp_baseline(self) -> None:
        incident = [
            observation("30 20", collector="rrc00", peer_ip="192.0.2.1"),
            observation(
                "30 20",
                collector="rrc01",
                peer_ip="192.0.2.2",
                timestamp=180,
            ),
        ]
        baseline = [
            observation("40 10", collector="rrc00", peer_ip="192.0.2.1"),
            observation(
                "40 10",
                collector="rrc01",
                peer_ip="192.0.2.2",
            ),
        ]
        samples, _ = deduplicate_samples(incident, "20", "route_leak", 60)
        edges = estimate_edges(samples)
        anomalies = estimate_edge_anomalies(
            samples, baseline, edges, 10_000, 11, 0.05
        )
        edge = next(
            row
            for row in anomalies
            if row["from_as"] == 20 and row["to_as"] == 30
        )
        self.assertEqual(edge["eligible_vp_count"], 2)
        self.assertGreater(
            edge["vp_balanced"]["anomaly_probability"], 0.75
        )
        self.assertGreater(
            edge["vp_balanced"]["probability_increase"]["mean"], 0
        )

    def test_edge_anomaly_is_unavailable_without_same_vp_baseline(self) -> None:
        incident = [observation("30 20")]
        baseline = [
            observation(
                "40 10", collector="rrc01", peer_ip="192.0.2.2"
            )
        ]
        samples, _ = deduplicate_samples(incident, "20", "route_leak", 60)
        edges = estimate_edges(samples)
        anomaly = estimate_edge_anomalies(
            samples, baseline, edges, 100, 3
        )[0]
        self.assertIsNone(
            anomaly["vp_balanced"]["anomaly_probability"]
        )


if __name__ == "__main__":
    unittest.main()
