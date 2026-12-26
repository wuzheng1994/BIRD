"""Decision guard for counterfactual first-hop override."""
import unittest

from replay_verify.runner import ReplayResult
from replay_verify.scoring import Decision, resolve_first_hop_fallback


class FirstHopOverrideTests(unittest.TestCase):
    def test_unique_counterfactual_positive_alternative_overrides(self):
        fallback = Decision('fallback', None, 'observed_equals_baseline', 0.0, 0.2)
        cf = ReplayResult(0, True, observed_pairs=20, first_hop_coverage=0.0)
        report = ReplayResult(1, True, observed_pairs=20, first_hop_coverage=0.0)
        alternative = ReplayResult(2, True, observed_pairs=20, first_hop_coverage=1.0)
        result = resolve_first_hop_fallback(fallback, [report, alternative],
                                            report_as=1, counterfactual=cf)
        self.assertEqual((result.verdict, result.chosen_as), ('override', 2))
        self.assertEqual(result.evidence['report_coverage'], 0.0)
        self.assertEqual(result.evidence['winner_coverage'], 1.0)

    def test_tie_or_unreliable_observations_stay_fallback(self):
        fallback = Decision('fallback', None, 'coverage_below_floor', 0.0, 0.2)
        cf = ReplayResult(0, True, observed_pairs=20, first_hop_coverage=0.0)
        report = ReplayResult(1, True, observed_pairs=20, first_hop_coverage=1.0)
        alternative = ReplayResult(2, True, observed_pairs=20, first_hop_coverage=1.0)
        self.assertEqual(resolve_first_hop_fallback(fallback, [report, alternative],
                         report_as=1, counterfactual=cf).verdict, 'fallback')
        alternative.first_hop_coverage = 0.0
        alternative.quality_flags = ('configured_origin_direction_not_supported_by_rib',)
        self.assertEqual(resolve_first_hop_fallback(fallback, [report, alternative],
                         report_as=1, counterfactual=cf).verdict, 'fallback')


if __name__ == '__main__':
    unittest.main()


