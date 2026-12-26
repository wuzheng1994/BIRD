import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from replay_verify.arbiter import _needs_first_hop_rescue, verify_event
from replay_verify.runner import ReplayResult
from replay_verify.scoring import Decision, resolve_first_hop_fallback


class FirstHopRescueTest(unittest.TestCase):
    def setUp(self):
        self.runs = [
            ReplayResult(1, True, similarity=0.4, observed_pairs=20,
                         first_hop_coverage=0.0),
            ReplayResult(2, True, similarity=0.4, observed_pairs=20,
                         first_hop_coverage=1.0),
        ]
        self.cf = ReplayResult(0, True, observed_pairs=20,
                               first_hop_coverage=0.0)
        self.fallback = Decision("fallback", None, "observed_equals_baseline", 0.4, 0.2)

    def test_default_fallback_rescue_overrides_wrong_claim(self):
        self.assertTrue(_needs_first_hop_rescue(
            self.fallback, self.runs, 1, counterfactual=False, dry_run=False))
        resolved = resolve_first_hop_fallback(
            self.fallback, self.runs, report_as=1, counterfactual=self.cf)
        self.assertEqual((resolved.verdict, resolved.chosen_as), ("override", 2))
        self.assertEqual([r.delta_c for r in self.runs], [None, None])

    def test_no_extra_counterfactual_for_other_decisions(self):
        for verdict, reason in [("accept", "ok"), ("override", "ok"),
                                ("fallback", "insufficient_margin")]:
            decision = Decision(verdict, 1, reason, 0.4, 0.2)
            self.assertFalse(_needs_first_hop_rescue(
                decision, self.runs, 1, counterfactual=False, dry_run=False))
        self.assertFalse(_needs_first_hop_rescue(
            self.fallback, self.runs, 1, counterfactual=True, dry_run=False))
        self.assertFalse(_needs_first_hop_rescue(
            self.fallback, self.runs, 1, counterfactual=False, dry_run=True))
        self.assertFalse(_needs_first_hop_rescue(
            self.fallback, self.runs, None, counterfactual=False, dry_run=False))

    def test_counterfactual_must_remove_first_hop(self):
        self.cf.first_hop_coverage = 0.25
        resolved = resolve_first_hop_fallback(
            self.fallback, self.runs, report_as=1, counterfactual=self.cf)
        self.assertEqual(resolved.verdict, "fallback")

    def test_default_verify_runs_one_extra_cf_only_for_fallback(self):
        cfg = SimpleNamespace(anomaly_type="leak", victim_asn=3,
                              root_asn=1, prefix="p")
        candset = SimpleNamespace(
            candidates=[SimpleNamespace(asn=1), SimpleNamespace(asn=2)],
            report_as=1, notes=[])
        calls = []

        def fake_run(event, asn, script, replay_cfg, **kwargs):
            calls.append((asn, kwargs.get("remove_cause", False)))
            if kwargs.get("remove_cause"):
                return ReplayResult(0, True, similarity=0.4, coverage=0.4,
                                    observed_pairs=20, first_hop_coverage=0.0)
            return ReplayResult(asn, True, similarity=0.4, coverage=0.4,
                                observed_pairs=20,
                                first_hop_coverage=1.0 if asn == 2 else 0.0)

        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "data" / "events" / "evt").mkdir(parents=True)
            with patch("replay_verify.arbiter.prepared_script", return_value=("script", cfg)), \
                 patch("replay_verify.arbiter.build_candidate_set", return_value=candset), \
                 patch("replay_verify.arbiter.candidate_dicts", return_value=[]), \
                 patch("replay_verify.arbiter.run_hypothesis", side_effect=fake_run), \
                 patch("replay_verify.arbiter.calibration.tau_for", return_value=0.2):
                result = verify_event("evt", project_root=root)
        self.assertEqual(result["decision"]["verdict"], "override")
        self.assertEqual(result["decision"]["chosen_as"], 2)
        self.assertEqual(calls, [(1, False), (2, False), (0, True)])
        self.assertTrue(result["policy"]["first_hop_rescue_counterfactual"])
        self.assertEqual(result["policy"]["counterfactual"], False)


if __name__ == "__main__":
    unittest.main()


