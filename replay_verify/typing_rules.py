"""Re-derive the anomaly type from the winning hypothesis.

A replay override replaces the blamed AS; keeping the old type can silently
contradict the new AS (e.g. a hijacker's AS reported as a route leak).  The rule
here is evidence-only: where does the AS sit in the ranked update paths?
"""

from __future__ import annotations

import json
from pathlib import Path


def _tokens(value) -> list[str]:
    return [tok for tok in str(value or "").replace(",", " ").split() if tok]


def derive_type(event_dir: Path, asn: int, limit: int = 5) -> str | None:
    path = Path(event_dir) / "score.json"
    if not path.is_file():
        return None
    try:
        scores = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    if not isinstance(scores, list):
        return None
    origin_hits = interior_hits = 0
    for record in scores[:limit]:
        tokens = _tokens(record.get("update_path"))
        if not tokens:
            continue
        if tokens[-1] == str(asn):
            origin_hits += 1
        elif str(asn) in tokens:
            interior_hits += 1
    if origin_hits > interior_hits:
        return "prefix_hijack"
    if interior_hits > origin_hits:
        return "route_leak"
    return None
