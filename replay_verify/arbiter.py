"""Orchestrate replay verification for one event and persist its verdict."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from . import calibration, config, pathset, typing_rules
from .candidates import build_candidate_set, candidate_dicts
from .patcher import UnsupportedReplay, prepared_script
from .runner import ReplayResult, run_hypothesis
from .scoring import Decision, anchor_forced, decide, first_hop_winner, legality, resolve_first_hop_fallback


def _write(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def _needs_first_hop_rescue(decision: Decision, runs: list[ReplayResult],
                            report_as: int | None, *, counterfactual: bool,
                            dry_run: bool) -> bool:
    return (not counterfactual and not dry_run and report_as is not None
            and decision.verdict == "fallback"
            and decision.reason in {"observed_equals_baseline", "coverage_below_floor"}
            and first_hop_winner(runs) is not None)


def verify_event(
    event_name: str,
    *,
    project_root: Path,
    max_candidates: int = config.DEFAULT_CANDIDATES,
    tau: float | None = None,
    dry_run: bool = False,
    apply: bool = False,
    counterfactual: bool = False,
    clean: bool = False,
    score_mode: str = "absolute",
    delta: float = config.DEFAULT_MARGIN,
) -> dict[str, Any]:
    started = time.time()
    event_path = config.event_dir(project_root, event_name)
    if not event_path.is_dir():
        raise FileNotFoundError(f"event directory not found: {event_path}")

    name = "verification_report.dryrun.json" if dry_run else "verification_report.json"
    try:
        script, replay_cfg = prepared_script(event_name)
    except UnsupportedReplay as exc:
        payload = {
            "event": event_name,
            "supported": False,
            "verdict": "abstain",
            "reason": str(exc),
            "candidates": [],
            "runs": [],
        }
        _write(event_path / name, payload)
        return payload

    excluded = [replay_cfg.victim_asn] if replay_cfg.victim_asn else []
    candset = build_candidate_set(
        event_name, event_path, limit=max_candidates, exclude=excluded
    )

    cf_similarity: float | None = None
    cf: ReplayResult | None = None
    if counterfactual and not dry_run:
        cf = run_hypothesis(event_name, 0, script, replay_cfg,
                            project_root=project_root, remove_cause=True, clean=clean)
        cf_similarity = cf.similarity

    runs: list[ReplayResult] = []
    for cand in candset.candidates:
        legal, tag = legality(cand.asn, replay_cfg)
        if not legal:
            runs.append(ReplayResult(asn=cand.asn, ok=False, error=tag))
            continue
        if dry_run:
            runs.append(ReplayResult(asn=cand.asn, ok=False, error="dry_run"))
            continue
        result = run_hypothesis(event_name, cand.asn, script, replay_cfg,
                                 project_root=project_root, clean=clean)
        if counterfactual and cf_similarity is not None and result.similarity is not None:
            result.counterfactual_similarity = cf_similarity
            result.delta_c = result.similarity - cf_similarity
        runs.append(result)

    effective_tau = tau if tau is not None else calibration.tau_for(replay_cfg.anomaly_type)
    decision: Decision = decide(runs, report_as=candset.report_as, tau=effective_tau,
                                    s_cf=cf_similarity, score_mode=score_mode, delta=delta)
    rescue_counterfactual = False
    if _needs_first_hop_rescue(decision, runs, candset.report_as,
                               counterfactual=counterfactual, dry_run=dry_run):
        cf = run_hypothesis(event_name, 0, script, replay_cfg,
                            project_root=project_root, remove_cause=True, clean=clean)
        rescue_counterfactual = True
    decision = resolve_first_hop_fallback(
        decision, runs, report_as=candset.report_as, counterfactual=cf
    )
    payload = {
        "event": event_name,
        "supported": True,
        "replay_config": {
            "anomaly_type": replay_cfg.anomaly_type,
            "observed_root": replay_cfg.root_asn,
            "victim": replay_cfg.victim_asn,
            "prefix": replay_cfg.prefix,
        },
        "candidates": candidate_dicts(candset),
        "runs": [r.as_dict() for r in runs],
        "decision": decision.as_dict(),
        "sensitivity": {
            "anchor_forced": anchor_forced(runs),
            "distinct_scores": len({round(r.similarity or 0.0, 12) for r in runs if r.ok}),
        },
        "policy": {"tau": effective_tau, "min_coverage": config.MIN_COVERAGE,
                   "max_candidates": max_candidates,
                   "counterfactual": counterfactual,
                   "counterfactual_similarity": cf_similarity,
                   "first_hop_rescue_counterfactual": rescue_counterfactual,
                   "first_hop_rescue_cf_similarity": cf.similarity if rescue_counterfactual and cf else None,
                   "replay_mode": "clean" if clean else "calibrated"},
        "elapsed_seconds": round(time.time() - started, 1),
        "notes": candset.notes,
    }
    _write(event_path / name, payload)

    if apply and decision.verdict == "override":
        _apply_override(event_path, decision)
    return payload


def _apply_override(event_path: Path, decision: Decision) -> None:
    """Rewrite the report's blamed AS, keeping an audit trail."""
    report_path = event_path / "root_cause_report.json"
    if not report_path.is_file():
        return
    report = json.loads(report_path.read_text(encoding="utf-8"))
    root_cause = report.setdefault("root_cause", {})
    previous = None
    for key in ("leaking_as", "attacker_as", "responsible_as"):
        if key in root_cause:
            previous = root_cause[key]
            root_cause[key] = decision.chosen_as
            break
    else:
        root_cause["attacker_as"] = decision.chosen_as
    report.setdefault("verification", {})["replay_override"] = {
        "from": previous,
        "to": decision.chosen_as,
        "similarity": decision.best_similarity,
        "tau": decision.tau,
        "reason": decision.reason,
    }
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False),
                           encoding="utf-8")


