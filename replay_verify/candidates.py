"""Build candidate root causes from the Ground evidence and the stored report.

This replaces the old behaviour of the verify driver, which only perturbed the
*true* root along the observed path.  Candidates now come from what Ground
actually surfaced, so a hypothesis the pipeline really produced can be tested.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable


@dataclass(frozen=True)
class Candidate:
    asn: int
    support: int  # how many evidence records mention this AS
    first_rank: int  # 1-based rank of the first record that mentions it
    source: str  # "report" | "evidence" | "both"

    def key(self) -> tuple[int, int]:
        return (-self.support, self.first_rank)


@dataclass
class CandidateSet:
    event: str
    report_as: int | None
    report_type: str | None
    candidates: list[Candidate] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _tokens(value: Any) -> list[str]:
    return [tok for tok in str(value or "").replace(",", " ").split() if tok]


def _as_int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def load_scores(event_dir: Path) -> list[dict[str, Any]]:
    path = event_dir / "score.json"
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return [row for row in data if isinstance(row, dict)] if isinstance(data, list) else []


def load_report(event_dir: Path) -> dict[str, Any]:
    path = event_dir / "root_cause_report.json"
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def report_responsible_as(report: dict[str, Any]) -> int | None:
    """Extract the AS the report blames, across report shapes."""
    root_cause = report.get("root_cause") or {}
    for key in ("leaking_as", "attacker_as", "responsible_as", "root_cause_as"):
        value = _as_int(root_cause.get(key))
        if value is not None:
            return value
    for key in ("leaking_as", "attacker_as", "responsible_as"):
        value = _as_int(root_cause.get(key))
        if value is not None:
            return value
    return None


def build_candidate_set(
    event_name: str,
    event_dir: Path,
    *,
    limit: int,
    exclude: Iterable[int] = (),
) -> CandidateSet:
    """Rank ASes by evidence support, then prepend the report's own answer."""
    scores = load_scores(event_dir)
    report = load_report(event_dir)
    report_as = report_responsible_as(report)

    support: dict[int, int] = {}
    first_rank: dict[int, int] = {}
    for index, record in enumerate(scores, start=1):
        seen: set[int] = set()
        for token in _tokens(record.get("update_path")):
            asn = _as_int(token)
            if asn is None or asn in seen:
                continue
            seen.add(asn)
            support[asn] = support.get(asn, 0) + 1
            first_rank.setdefault(asn, index)

    banned = {int(value) for value in exclude if value is not None}
    ranked = [
        Candidate(asn=asn, support=support[asn], first_rank=first_rank[asn], source="evidence")
        for asn in support
        if asn not in banned
    ]
    ranked.sort(key=lambda cand: cand.key())
    ranked = ranked[:limit]

    result = CandidateSet(
        event=event_name,
        report_as=report_as,
        report_type=report.get("anomaly_type"),
    )
    if report_as is not None and report_as not in banned:
        result.candidates.append(
            Candidate(asn=report_as, support=support.get(report_as, 0),
                      first_rank=first_rank.get(report_as, 0), source="report")
        )
    for cand in ranked:
        if cand.asn == report_as:
            continue
        result.candidates.append(cand)
    if report_as is None:
        result.notes.append("report has no responsible AS; only evidence candidates")
    if not result.candidates:
        result.notes.append("no candidates: empty score.json and no report AS")
    return result


def candidate_dicts(candidateset: CandidateSet) -> list[dict[str, Any]]:
    return [
        {"as": cand.asn, "support": cand.support, "first_rank": cand.first_rank,
         "source": cand.source}
        for cand in candidateset.candidates
    ]
