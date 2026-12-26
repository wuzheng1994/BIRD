from __future__ import annotations

import sys
import unittest
from pathlib import Path


MODULE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MODULE_DIR))

from evaluate import (  # noqa: E402
    aggregate_results,
    choose_single_vp,
    count_mle_lookup,
    evaluate_predictions,
)
from vp_model import (  # noqa: E402
    Observation,
    PropagationSample,
    as_path,
)


def sample(vp: str, chain: tuple[str, ...]) -> PropagationSample:
    collector, peer = vp.split(":")
    observation = Observation(
        timestamp=120,
        collector=collector,
        peer_asn=peer,
        peer_ip="192.0.2.1",
        prefix="203.0.113.0/24",
        path=as_path(" ".join(reversed(chain))),
    )
    return PropagationSample(observation, chain, 2)


class EvaluationTests(unittest.TestCase):
    def test_single_vp_selection_prefers_largest_training_sample(self) -> None:
        samples = [
            sample("rrc00:1", ("10", "20")),
            sample("rrc00:1", ("10", "20")),
            sample("rrc01:2", ("10", "30")),
        ]
        self.assertEqual(choose_single_vp(samples), "rrc00:1:192.0.2.1")

    def test_perfect_prediction_has_zero_scores(self) -> None:
        test = [sample("rrc02:3", ("10", "20"))]
        candidates = {("10", "20"), ("10", "30")}
        predictions = {
            ("10", "20"): (1.0, 0.9, 1.0, 10.0, 1.0),
            ("10", "30"): (0.0, 0.0, 0.1, 1.0, 10.0),
        }
        result = evaluate_predictions(test, candidates, predictions, 1)
        self.assertIsNotNone(result)
        assert result is not None
        self.assertLess(result["brier_score"], 1e-20)
        self.assertLess(result["log_loss"], 1e-9)
        self.assertEqual(result["posterior_predictive_coverage"], 1.0)
        self.assertEqual(result["top_k_edge_recall"], 1.0)

    def test_count_mle_uses_raw_pooled_ratio(self) -> None:
        samples = [
            sample("rrc00:1", ("10", "20")),
            sample("rrc00:1", ("10", "20")),
            sample("rrc01:2", ("10", "30")),
        ]
        lookup = count_mle_lookup(samples)
        self.assertAlmostEqual(lookup[("10", "20")][0], 2 / 3)
        self.assertAlmostEqual(lookup[("10", "30")][0], 1 / 3)
        self.assertIsNone(lookup[("10", "20")][3])
        self.assertIsNone(lookup[("10", "20")][4])

    def test_count_mle_has_no_predictive_coverage(self) -> None:
        test = [sample("rrc02:3", ("10", "20"))]
        candidates = {("10", "20"), ("10", "30")}
        predictions = {
            ("10", "20"): (1.0, 1.0, 1.0, None, None),
            ("10", "30"): (0.0, 0.0, 0.0, None, None),
        }
        result = evaluate_predictions(test, candidates, predictions, 1)
        self.assertIsNotNone(result)
        assert result is not None
        self.assertIsNone(result["posterior_predictive_coverage"])
        self.assertIsNone(result["coverage_error_from_95"])
        self.assertLess(result["brier_score"], 1e-20)

    def test_aggregate_pairs_methods_by_fold(self) -> None:
        rows = []
        for method, brier in (
            ("single_vp", 0.4),
            ("pooled", 0.3),
            ("vp_balanced", 0.2),
            ("count_mle", 0.35),
        ):
            rows.append(
                {
                    "event_name": "event",
                    "held_out_vp": "vp",
                    "method": method,
                    "brier_score": brier,
                    "log_loss": brier,
                    "posterior_predictive_coverage": 0.9,
                    "coverage_error_from_95": 0.05,
                    "top_k_edge_recall": 1.0,
                }
            )
        result = aggregate_results(rows, 7)
        test = next(
            item
            for item in result["paired_wilcoxon_tests"]
            if item["baseline"] == "pooled" and item["metric"] == "brier_score"
        )
        self.assertAlmostEqual(test["mean_difference"], -0.1)
        count_test = next(
            item
            for item in result["paired_wilcoxon_tests"]
            if item["baseline"] == "count_mle" and item["metric"] == "brier_score"
        )
        self.assertAlmostEqual(count_test["mean_difference"], -0.15)


if __name__ == "__main__":
    unittest.main()
