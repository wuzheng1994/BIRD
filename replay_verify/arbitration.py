"""Run candidate arbitration independently of the misattribution experiment."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import config
from .arbiter import verify_event


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event-name", required=True, help="Event ID under data/events")
    parser.add_argument("--project-root", type=Path, default=config.PROJECT_ROOT)
    parser.add_argument("--candidates", type=int, default=config.DEFAULT_CANDIDATES)
    parser.add_argument("--tau", type=float, help="Override the per-type acceptance threshold")
    parser.add_argument("--counterfactual", action="store_true", help="Also replay without the candidate intervention")
    parser.add_argument("--score-mode", choices=("absolute", "relative"), default="absolute")
    parser.add_argument("--delta", type=float, default=config.DEFAULT_MARGIN)
    parser.add_argument("--clean", action="store_true", help="Drop calibration anchors and export trees")
    parser.add_argument("--json", action="store_true", help="Print the complete verification report")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Prepare candidates without running BGPy")
    mode.add_argument("--apply", action="store_true", help="Update root_cause_report.json on an override verdict")
    args = parser.parse_args(argv)
    if not args.event_name or args.event_name in {'.', '..'} or Path(args.event_name).name != args.event_name:
        parser.error("--event-name must be a single directory name")
    if args.candidates < 1:
        parser.error("--candidates must be positive")
    root = args.project_root.resolve()
    event = config.event_dir(root, args.event_name)
    if not event.is_dir():
        parser.error(f"Run RCA first or supply the event directory: {event}")
    result = verify_event(
        args.event_name, project_root=root, max_candidates=args.candidates,
        tau=args.tau, dry_run=args.dry_run, apply=args.apply,
        counterfactual=args.counterfactual, clean=args.clean,
        score_mode=args.score_mode, delta=args.delta,
    )
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        decision = result.get("decision", result)
        if not result["supported"]:
            print(f"Unsupported replay: {result['reason']}")
        elif args.dry_run:
            print(f"Prepared {len(result['candidates'])} candidates; no simulation started.")
        else:
            print(f"Verdict: {decision['verdict']}; reason: {decision['reason']}")
        name = "verification_report.dryrun.json" if args.dry_run else "verification_report.json"
        print(f"Report: {event / name}")
    return 0 if result["supported"] else 2
