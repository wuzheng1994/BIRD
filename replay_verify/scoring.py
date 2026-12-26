"""Decision rules for replay verification.

Three guards separate a *useful* verdict from a confident-looking number:

1. legality  - reject hypotheses that cannot exist (the victim AS, AS 0, ...)
2. coverage  - a run that covers almost none of the observations is
               inconclusive, not negative
3. sensitivity - if two different hypotheses produce bit-identical output the
               simulation is anchored to the observed paths and cannot
               discriminate; the verifier must abstain instead of ranking noise
"""

from __future__ import annotations

from dataclasses import dataclass

from . import config
from .patcher import ReplayConfig
from .runner import ReplayResult


def legality(asn: int, cfg: ReplayConfig) -> tuple[bool, str]:
    if asn <= 0:
        return False, "invalid_asn"
    if cfg.victim_asn is not None and asn == cfg.victim_asn:
        return False, "victim_as_cannot_be_attacker"
    if asn == cfg.root_asn:
        return True, "true_root"
    return True, "alternative"


def is_sensitive(results: list[ReplayResult]) -> tuple[bool, str]:
    """Two hypotheses must not produce identical output."""
    usable = [r for r in results if r.ok and r.similarity is not None]
    if len(usable) < 2:
        return True, "single_candidate"
    fingerprints = {
        (round(r.similarity or 0.0, 12), r.coverage, r.covered_pairs) for r in usable
    }
    if len(fingerprints) == 1:
        return False, "identical_outputs"
    return True, "ok"


def anchor_forced(results: list[ReplayResult]) -> bool:
    """True when the run leans on observed first-hop anchors / export trees."""
    keys = ("event_observed_first_hop_anchors_used", "event_observed_export_tree_used")
    usable = [r for r in results if r.ok]
    if not usable:
        return False
    return all(any(key in flags for key in keys) for r in usable for flags in [r.quality_flags])


@dataclass
class Decision:
    verdict: str  # accept | override | fallback | abstain
    chosen_as: int | None
    reason: str
    best_similarity: float | None
    tau: float
    keep_report: bool = False
    score_mode: str = "absolute"
    s_cf: float | None = None
    scores: dict | None = None
    evidence: dict | None = None

    def diagnosis(self) -> str:
        reason = self.reason or ""
        if reason.startswith("insensitive"):
            return "anchor_forced"
        if reason == "coverage_below_floor":
            return "not_observable"
        if reason == "no_usable_run":
            return "no_run"
        if reason == "observed_equals_baseline":
            return "observed_equals_baseline"
        if reason == "no_candidate_passes_tau":
            return "replay_rejects_all"
        if reason == "insufficient_margin":
            return "ambiguous_competition"
        if reason == "score_below_tau":
            return "score_below_tau"
        if reason == "weak_support":
            return "weak_support"
        if reason == "single_candidate":
            return "single_candidate"
        return "ok"

    def as_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "chosen_as": self.chosen_as,
            "reason": self.reason,
            "diagnosis": self.diagnosis(),
            "best_similarity": self.best_similarity,
            "tau": self.tau,
            "score_mode": self.score_mode,
            "s_cf": self.s_cf,
            "scores": self.scores,
            "evidence": self.evidence,
        }


def first_hop_winner(results: list[ReplayResult]) -> tuple[ReplayResult, ReplayResult] | None:
    """Return a unique, well-observed first-hop winner and runner-up, if any."""
    if len(results) < 2 or any(not r.ok or r.first_hop_coverage is None for r in results):
        return None
    forbidden = {
        "small_observed_path_sample",
        "configured_origin_direction_not_supported_by_rib",
        "event_rib_used_for_leak_target_calibration",
        "event_rib_used_for_topology_calibration",
        "event_observed_first_hop_anchors_used",
        "event_observed_export_tree_used",
        "transient_updates_mixed_in_static_comparison",
    }
    if any((r.observed_pairs or 0) < 10 or forbidden.intersection(r.quality_flags) for r in results):
        return None
    ranked = sorted(results, key=lambda r: r.first_hop_coverage or 0.0, reverse=True)
    winner, runner_up = ranked[:2]
    strength = winner.first_hop_coverage or 0.0
    margin = strength - (runner_up.first_hop_coverage or 0.0)
    if strength < 0.5 or margin < 0.5:
        return None
    return winner, runner_up


def resolve_first_hop_fallback(
    decision: Decision,
    results: list[ReplayResult],
    *,
    report_as: int | None,
    counterfactual: ReplayResult | None,
) -> Decision:
    """Resolve a fallback only when a counterfactual replay footprint isolates one AS.

    The first-hop set is weaker evidence than a same-receiver path match, so
    both a unique candidate and a cause-free baseline are required.
    """
    if decision.verdict != "fallback" or decision.reason not in {
        "observed_equals_baseline", "coverage_below_floor"
    } or report_as is None or counterfactual is None:
        return decision
    if (not counterfactual.ok or counterfactual.first_hop_coverage is None
            or counterfactual.first_hop_coverage > 1e-9):
        return decision
    forbidden = {
        "small_observed_path_sample",
        "configured_origin_direction_not_supported_by_rib",
        "event_rib_used_for_leak_target_calibration",
        "event_rib_used_for_topology_calibration",
        "event_observed_first_hop_anchors_used",
        "event_observed_export_tree_used",
        "transient_updates_mixed_in_static_comparison",
    }
    if (counterfactual.observed_pairs or 0) < 10 or forbidden.intersection(counterfactual.quality_flags):
        return decision
    winners = first_hop_winner(results)
    if winners is None:
        return decision
    winner, runner_up = winners
    strength = winner.first_hop_coverage or 0.0
    verdict = "accept" if winner.asn == report_as else "override"
    reason = ("counterfactual_first_hop_support" if verdict == "accept"
              else "counterfactual_first_hop_override")
    report_run = next((r for r in results if r.asn == report_as), None)
    return Decision(
        verdict, winner.asn, reason,
        decision.best_similarity, decision.tau,
        score_mode=decision.score_mode, s_cf=decision.s_cf,
        scores=decision.scores,
        evidence={
            "metric": "observed_first_hop_coverage",
            "winner_coverage": strength,
            "report_coverage": report_run.first_hop_coverage if report_run else None,
            "runner_up_coverage": runner_up.first_hop_coverage,
            "counterfactual_coverage": counterfactual.first_hop_coverage,
            "observed_receiver_prefix_pairs": winner.observed_pairs,
            "base_fallback_reason": decision.reason,
        },
    )


def candidate_scores(
    results: list[ReplayResult],
    *,
    s_cf: float | None,
    score_mode: str = "absolute",
    epsilon: float = config.COUNTERFACTUAL_EPSILON,
) -> dict[int, float]:
    """Score each hypothesis.

    ``relative``: R(a) = S(a)/S_cf, capped at 1 - how much of the footprint the
    cause explains beyond the cause-free baseline.
    ``margin`` (fallback when S_cf is tiny): M(a) = S(a) - max_{b != a} S(b).
    """
    usable = [r for r in results if r.ok and r.score() is not None]
    if score_mode == "absolute" or s_cf is None:
        return {r.asn: r.score() or 0.0 for r in usable}
    if s_cf >= epsilon:
        return {r.asn: min(1.0, (r.score() or 0.0) / s_cf) for r in usable}
    out: dict[int, float] = {}
    for r in usable:
        others = [x.score() or 0.0 for x in usable if x.asn != r.asn]
        out[r.asn] = (r.score() or 0.0) - (max(others) if others else 0.0)
    return out


def decide(
    results: list[ReplayResult],
    *,
    report_as: int | None,
    tau: float = config.DEFAULT_TAU,
    s_cf: float | None = None,
    score_mode: str = "absolute",
    delta: float = config.DEFAULT_MARGIN,
) -> Decision:
    usable = [r for r in results if r.ok and r.score() is not None]
    if not usable:
        return Decision("fallback", None, "no_usable_run", None, tau,
                        keep_report=True, score_mode=score_mode, s_cf=s_cf)

    scores = candidate_scores(usable, s_cf=s_cf, score_mode=score_mode)
    effective_mode = score_mode
    if score_mode == "relative" and (s_cf is None or s_cf < config.COUNTERFACTUAL_EPSILON):
        effective_mode = "margin"

    signatures = {(round(scores.get(r.asn, 0.0), 12), r.coverage) for r in usable}
    if len(usable) >= 2 and len(signatures) == 1:
        # Every hypothesis scores the same: the replay cannot discriminate.
        return Decision("fallback", None, "observed_equals_baseline",
                        usable[0].score(), tau, keep_report=True,
                        score_mode=effective_mode, s_cf=s_cf, scores=scores)

    sensitive, why = is_sensitive(usable)
    if not sensitive:
        return Decision("fallback", None, "insensitive:" + why, None, tau,
                        keep_report=True, score_mode=effective_mode, s_cf=s_cf,
                        scores=scores)

    covered = [r for r in usable if (r.coverage or 0.0) >= config.MIN_COVERAGE]
    if not covered:
        return Decision("fallback", None, "coverage_below_floor",
                        max(scores.values()), tau, keep_report=True,
                        score_mode=effective_mode, s_cf=s_cf, scores=scores)

    best = max(covered, key=lambda r: scores.get(r.asn, 0.0))
    best_score = scores.get(best.asn, 0.0)
    report_score = scores.get(report_as, 0.0) if report_as is not None else 0.0
    if best_score <= 0.0 and effective_mode != "margin":
        # Every covered hypothesis reproduces the footprint with or without the
        # cause: the replay says nothing about this event.
        return Decision("fallback", None, "observed_equals_baseline",
                        best.score(), tau, keep_report=True,
                        score_mode=effective_mode, s_cf=s_cf, scores=scores)
    if best_score < tau:
        report_run = next(
            (r for r in covered if report_as is not None and r.asn == report_as), None
        )
        if report_run is not None and report_score > 0.0:
            return Decision("fallback", None, "weak_support", report_run.score(), tau,
                            keep_report=True, score_mode=effective_mode, s_cf=s_cf,
                            scores=scores)
        return Decision("abstain", None, "score_below_tau", best.score(), tau,
                        score_mode=effective_mode, s_cf=s_cf, scores=scores)
    if report_as is not None and best.asn == report_as:
        return Decision("accept", best.asn, "report_supported", best.score(), tau,
                        score_mode=effective_mode, s_cf=s_cf, scores=scores)
    if best_score - report_score < delta:
        # The winner is not clearly better than the report: keep the report.
        return Decision("fallback", None, "insufficient_margin", best.score(), tau,
                        keep_report=True, score_mode=effective_mode, s_cf=s_cf,
                        scores=scores)
    return Decision("override", best.asn, "better_candidate_found", best.score(), tau,
                    score_mode=effective_mode, s_cf=s_cf, scores=scores)


