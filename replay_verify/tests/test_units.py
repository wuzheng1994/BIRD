"""Unit tests that need neither BGPy nor the network."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from replay_verify.candidates import build_candidate_set, report_responsible_as
from replay_verify.patcher import (
    HIJACK_BLOCK,
    LEAK_ANCHOR_LINE,
    LEAK_ROOT_BLOCK,
    UnsupportedReplay,
    parse_config,
    patch_source,
)
from replay_verify.runner import ReplayResult
from replay_verify.scoring import decide, is_sensitive, legality


SCRIPT_TEMPLATE = '''CONFIG = EventConfig(
    event_id='20151204_1930',
    event_name='Hijack event',
    anomaly_type='hijack',
    canonical_prefix='172.81.128.0/21',
    root_asn=203959,
    victim_asn=46664,
    caida_snapshot=datetime(2015, 12, 1),
)
''' + HIJACK_BLOCK + '''
    anchored = Announcement(
        prefix=prefix,
        as_path=(first_hop_asn, config.root_asn),
        seed_asn=first_hop_asn,
        next_hop_asn=first_hop_asn,
    )
    scenario_config = ScenarioConfig(
        override_attacker_asns=frozenset({config.root_asn}),
    )


if __name__ == "__main__":
    run_cli(CONFIG)
'''


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.event = Path(self.tmp.name) / "data" / "events" / "evt"
        self.event.mkdir(parents=True)
        scores = [
            {"update_path": "1 2 3"},
            {"update_path": "1 2 4"},
            {"update_path": "1 7 8"},
        ]
        (self.event / "score.json").write_text(json.dumps(scores), encoding="utf-8")
        report = {"anomaly_type": "prefix_hijack", "root_cause": {"attacker_as": 7}}
        (self.event / "root_cause_report.json").write_text(json.dumps(report), encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_report_as_first_then_support_order(self):
        cands = build_candidate_set("evt", self.event, limit=3)
        self.assertEqual(cands.report_as, 7)
        self.assertEqual(cands.candidates[0].asn, 7)
        self.assertEqual(cands.candidates[0].source, "report")
        # 1 appears in every record -> highest support among the rest
        self.assertEqual(cands.candidates[1].asn, 1)
        self.assertEqual(cands.candidates[1].support, 3)

    def test_victim_excluded(self):
        cands = build_candidate_set("evt", self.event, limit=5, exclude=[1])
        self.assertNotIn(1, [c.asn for c in cands.candidates])

    def test_report_as_missing(self):
        (self.event / "root_cause_report.json").write_text('{"anomaly_type": "other"}', encoding="utf-8")
        self.assertIsNone(report_responsible_as({"root_cause": {}}))


LEAK_TEMPLATE = '''CONFIG = EventConfig(
    event_id='20150612_0843',
    event_name='Leak event',
    anomaly_type='leak',
    canonical_prefix='192.0.2.0/24',
    root_asn=4788,
    victim_asn=None,
    caida_snapshot=datetime(2015, 6, 1),
)
''' + LEAK_ROOT_BLOCK + '''
    ''' + LEAK_ANCHOR_LINE + '''
    scenario_config = ScenarioConfig(
        override_attacker_asns=frozenset({config.root_asn}),
    )


if __name__ == "__main__":
    run_cli(CONFIG)
'''


class PatcherTests(unittest.TestCase):
    def test_config_parsed(self):
        cfg = parse_config(SCRIPT_TEMPLATE)
        self.assertEqual(cfg.root_asn, 203959)
        self.assertEqual(cfg.victim_asn, 46664)
        self.assertEqual(cfg.anomaly_type, "hijack")

    def test_patch_adds_switch(self):
        patched = patch_source(SCRIPT_TEMPLATE)
        self.assertIn('os.environ.get("INJECT_AS"', patched)
        self.assertIn("as_path=(first_hop_asn, inject)", patched)

    def test_leak_is_patched(self):
        patched = patch_source(LEAK_TEMPLATE)
        self.assertIn("leak_inject", patched)
        self.assertIn("anchor = (leak_inject, *anchor[1:])", patched)

    def test_recovery_rejected(self):
        recovery = SCRIPT_TEMPLATE.replace("anomaly_type='hijack'", "anomaly_type='recovery'")
        with self.assertRaises(UnsupportedReplay):
            patch_source(recovery)


def run(asn, sim, cov=1.0, ok=True):
    return ReplayResult(asn=asn, ok=ok, similarity=sim, coverage=cov,
                        covered_pairs=10, observed_pairs=10)


class DecisionTests(unittest.TestCase):
    def test_accept_when_report_wins(self):
        d = decide([run(203959, 0.96), run(6772, 0.0)], report_as=203959, tau=0.396)
        self.assertEqual(d.verdict, "accept")
        self.assertEqual(d.chosen_as, 203959)

    def test_override_when_other_wins(self):
        d = decide([run(203959, 0.96), run(6772, 0.10)], report_as=6772, tau=0.396)
        self.assertEqual(d.verdict, "override")
        self.assertEqual(d.chosen_as, 203959)

    def test_fallback_when_identical_scores(self):
        d = decide([run(205784, 0.7395), run(52025, 0.7395)], report_as=52025, tau=0.396)
        self.assertEqual(d.verdict, "fallback")
        self.assertTrue(d.keep_report)
        self.assertIn("observed_equals_baseline", d.reason)

    def test_abstain_when_report_also_fails(self):
        # report AS scores 0, an alternative scores positive but below tau
        d = decide([run(1, 0.0), run(2, 0.2)], report_as=1, tau=0.396)
        self.assertEqual(d.verdict, "abstain")
        self.assertIn("tau", d.reason)

    def test_fallback_on_weak_support(self):
        d = decide([run(1, 0.2), run(2, 0.1)], report_as=1, tau=0.396)
        self.assertEqual(d.verdict, "fallback")
        self.assertEqual(d.reason, "weak_support")

    def test_fallback_on_low_coverage(self):
        d = decide([run(1, 0.9, cov=0.0), run(2, 0.1, cov=0.0)], report_as=1, tau=0.396)
        self.assertEqual(d.verdict, "fallback")
        self.assertIn("coverage", d.reason)

    def test_victim_is_illegal(self):
        cfg = parse_config(SCRIPT_TEMPLATE)
        legal, tag = legality(46664, cfg)
        self.assertFalse(legal)
        self.assertEqual(tag, "victim_as_cannot_be_attacker")

    def test_sensitivity_needs_two_runs(self):
        sensitive, why = is_sensitive([run(1, 0.5)])
        self.assertTrue(sensitive)
        self.assertEqual(why, "single_candidate")


if __name__ == "__main__":
    unittest.main()


class CalibrationTests(unittest.TestCase):
    def test_youden_separates_cleanly(self):
        from replay_verify.calibration import youden_threshold
        tau, j, tpr, fpr = youden_threshold([0.9, 0.8], [0.1, 0.2, 0.3])
        self.assertGreater(tau, 0.3)
        self.assertLessEqual(tau, 0.8)
        self.assertEqual(j, 1.0)
        self.assertEqual(tpr, 1.0)
        self.assertEqual(fpr, 0.0)

    def test_tau_for_uses_table_then_fallback(self):
        from replay_verify.calibration import tau_for
        from replay_verify import config
        table = {"tau_by_type": {"leak": {"tau": 0.537}, "hijack": {"tau": 0.396}}}
        self.assertEqual(tau_for("leak", table), 0.537)
        self.assertEqual(tau_for("hijack", table), 0.396)
        self.assertEqual(tau_for("recovery", table), config.DEFAULT_TAU)
        self.assertEqual(tau_for("leak", {}), config.DEFAULT_TAU)

class SingleCandidateTests(unittest.TestCase):
    def test_single_candidate_above_tau_is_accepted(self):
        # one usable run only: must not be mistaken for "no discrimination"
        d = decide([run(1239, 1.0)], report_as=1239, tau=0.396)
        self.assertEqual(d.verdict, "accept")

    def test_single_candidate_below_tau_falls_back(self):
        d = decide([run(1239, 0.2)], report_as=1239, tau=0.396)
        self.assertEqual(d.verdict, "fallback")
        self.assertEqual(d.reason, "weak_support")

    def test_diagnosis_codes(self):
        self.assertEqual(decide([run(1, 0.5), run(2, 0.5)], report_as=1).diagnosis(),
                         "observed_equals_baseline")
        self.assertEqual(decide([run(1, 0.9, cov=0.0), run(2, 0.1, cov=0.0)],
                                report_as=1).diagnosis(), "not_observable")
        self.assertEqual(decide([], report_as=1).diagnosis(), "no_run")


class CleanPatchTests(unittest.TestCase):
    def test_clean_verify_block_added(self):
        patched = patch_source(SCRIPT_TEMPLATE)
        self.assertIn("CLEAN_VERIFY", patched)
        self.assertIn("EVENT_EXPORT_TARGETS = {}", patched)