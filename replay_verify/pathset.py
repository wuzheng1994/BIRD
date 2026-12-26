"""Exact path-set agreement between observed and simulated routes.

The similarity metric used for DeltaC is an LCS ratio, so a route that differs
by a single hop still scores high (e.g. 0.875).  This module adds a stricter
view: how many observed receiver/prefix pairs are reproduced *exactly*.

It is a diagnostic, not a decision input, so the calibrated thresholds stay
valid.
"""

from __future__ import annotations

import json
from pathlib import Path


def match_rate(run_dir: Path) -> float | None:
    path = Path(run_dir) / "similarity_vs_real_rib.json"
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    details = payload.get("path_details") or []
    if not details:
        return None
    exact = total = 0
    for row in details:
        observed = row.get("observed_path")
        simulated = row.get("simulated_same_receiver_path")
        if observed is None:
            continue
        total += 1
        if simulated is not None and list(observed) == list(simulated):
            exact += 1
    if not total:
        return None
    return exact / total


def coverage(run_dir: Path) -> float | None:
    path = Path(run_dir) / "similarity_vs_real_rib.json"
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    counts = payload.get("counts") or {}
    observed = counts.get("observed_receiver_prefix_pairs") or 0
    covered = counts.get("covered_observed_receiver_prefix_pairs") or 0
    if not observed:
        return None
    return covered / observed
