"""Generate replay scenarios for events that never had one.

The delivery ships 30 hand-written ``replay_<event>.py`` files.  Everything else
in ``data/events`` has RCA artifacts but no simulation scenario.  This module
builds one from the event's own evidence:

* prefix / anomaly type from the stored report,
* the anomalous AS from the top-ranked evidence path (not from the report),
* the legitimate origin from the pre-event RIB,
* the nearest CAIDA snapshot available in the cache.

The generated file is a thin shim: it loads the already-patched template for the
event type, swaps ``CONFIG`` and clears the event-specific anchors, then runs the
normal CLI.  That keeps the simulation free of hand-tuned first-hop anchors,
which is also what the sensitivity guard wants.
"""

from __future__ import annotations

import csv
import json
import re
from collections import Counter
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path

from . import config, type1
from .patcher import patch_source

REPORT_TYPE = {
    "prefix_hijack": "hijack",
    "type_1_hijack": "hijack",
    "route_leak": "leak",
    "recovery": "recovery",
}

TEMPLATES = {
    "hijack": "replay_20151204_1930.py",
    "leak": "replay_20150612_0843.py",
    "type1": "replay_20220203_fp.py",
}

SHIM = '''"""Generated replay shim for {event_id} ({anomaly_type})."""
import importlib.util
import json
import os
import sys
from datetime import datetime
from pathlib import Path

os.environ.setdefault("REPLAY_TOLERATE_TOPOLOGY", "1")
TEMPLATE = Path({template!r})
SPEC = json.loads(Path(__file__).with_suffix(".json").read_text(encoding="utf-8"))
_spec = importlib.util.spec_from_file_location("replay_template", TEMPLATE)
_module = importlib.util.module_from_spec(_spec)
sys.modules["replay_template"] = _module
_spec.loader.exec_module(_module)

_module.CONFIG = _module.EventConfig(
    event_id=SPEC["event_id"],
    event_name=SPEC.get("event_name") or SPEC["event_id"],
    anomaly_type=("hijack" if SPEC["anomaly_type"] == "type1" else SPEC["anomaly_type"]),
    canonical_prefix=SPEC["prefix"],
    root_asn=int(SPEC["root_asn"]),
    victim_asn=(None if SPEC.get("victim_asn") is None else int(SPEC["victim_asn"])),
    caida_snapshot=datetime.fromisoformat(SPEC["caida_snapshot"]),
)
_module.EVENT_ATTACK_FIRST_HOPS = ()
_module.EVENT_CP_OVERRIDES = frozenset()
_module.EVENT_PEER_OVERRIDES = frozenset()
_module.EVENT_EXPORT_TARGETS = {{}}
{type1_hook}
_module.run_cli(_module.CONFIG)
'''


@dataclass
class Spec:
    event_id: str
    anomaly_type: str
    prefix: str
    root_asn: int
    victim_asn: int | None
    caida_snapshot: str
    source: str = "evidence"
    notes: str = ""


def _rows(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    with path.open(encoding="utf-8", errors="ignore") as handle:
        return list(csv.DictReader(handle))


def _origin(row: dict) -> int | None:
    tokens = (row.get("as_path") or "").split()
    try:
        return int(tokens[-1]) if tokens else None
    except ValueError:
        return None


def _top_tokens(event_dir: Path, field: str) -> list[str]:
    path = event_dir / "score.json"
    if not path.is_file():
        return []
    try:
        scores = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return []
    if not isinstance(scores, list) or not scores:
        return []
    return [tok for tok in str(scores[0].get(field) or "").split() if tok]


def _top_path_origin(event_dir: Path) -> int | None:
    path = event_dir / "score.json"
    if not path.is_file():
        return None
    try:
        scores = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    if not isinstance(scores, list) or not scores:
        return None
    tokens = str(scores[0].get("update_path") or "").split()
    try:
        return int(tokens[-1]) if tokens else None
    except ValueError:
        return None


def _leak_candidate(event_dir: Path) -> int | None:
    path = event_dir / "relationship_validation.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    candidates = data.get("route_leak_candidates") or []
    if candidates:
        try:
            return int(candidates[0].get("leaking_as"))
        except (TypeError, ValueError):
            return None
    return None


def _report_as(event_dir: Path) -> int | None:
    path = event_dir / "root_cause_report.json"
    if not path.is_file():
        return None
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    root_cause = report.get("root_cause") or {}
    for key in ("leaking_as", "attacker_as"):
        try:
            value = root_cause.get(key)
            if value:
                return int(value)
        except (TypeError, ValueError):
            continue
    return None


def _top_rib_origin(event_dir: Path) -> int | None:
    path = event_dir / "score.json"
    if not path.is_file():
        return None
    try:
        scores = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    if not isinstance(scores, list) or not scores:
        return None
    tokens = str(scores[0].get("rib_path") or "").split()
    try:
        return int(tokens[-1]) if tokens else None
    except ValueError:
        return None


def _any_baseline_origin(event_dir: Path) -> int | None:
    origins = Counter()
    for row in _rows(event_dir / "rib_before_incident.csv"):
        origin = _origin(row)
        if origin:
            origins[origin] += 1
    return origins.most_common(1)[0][0] if origins else None


def _baseline_origin(event_dir: Path, prefix: str) -> int | None:
    rows = _rows(event_dir / "rib_before_incident.csv")
    origins = Counter()
    for row in rows:
        if row.get("prefix") == prefix:
            origin = _origin(row)
            if origin:
                origins[origin] += 1
    if origins:
        return origins.most_common(1)[0][0]
    return None


def _snapshot_for(start: str) -> str | None:
    """First day of the event month, snapped to an available cache snapshot."""
    match = re.search(r"(\d{4})[-/](\d{1,2})", start or "")
    if not match:
        return None
    year, month = int(match.group(1)), int(match.group(2))
    cache = config.caida_cache_dir()
    available = sorted(
        item.name for item in cache.iterdir()
        if item.name.startswith("CAIDAASGraphCollector_")
    ) if cache.is_dir() else []
    months = []
    for name in available:
        found = re.search(r"(\d{4})\.(\d{2})\.01", name)
        if found:
            months.append((int(found.group(1)), int(found.group(2)), name))
    eligible = [entry for entry in months if (entry[0], entry[1]) <= (year, month)]
    if not eligible:
        return None
    best = max(eligible)
    return f"{best[0]:04d}-{best[1]:02d}-01"


def build_spec(event_dir: Path) -> Spec | None:
    report_path = event_dir / "root_cause_report.json"
    if not report_path.is_file():
        return None
    report = json.loads(report_path.read_text(encoding="utf-8"))
    anomaly_type = REPORT_TYPE.get(str(report.get("anomaly_type")))
    if anomaly_type in (None, "recovery"):
        return None
    prefix = report.get("prefix")
    if not prefix:
        return None
    start = report.get("start_time") or ""
    snapshot = _snapshot_for(start)
    if not snapshot:
        return None

    if anomaly_type == "hijack":
        upd = _top_tokens(event_dir, "update_path")
        rib = _top_tokens(event_dir, "rib_path")
        origin_unchanged = bool(upd and rib and upd[-1] == rib[-1])
        if str(report.get("anomaly_type")) == "type_1_hijack" or (
            origin_unchanged and len(upd) >= 2
        ):
            # Forged origin: the attacker sits right before the legitimate origin.
            anomaly_type = "type1"
            root = int(upd[-2]) if len(upd) >= 2 else None
            victim = int(upd[-1]) if upd else None
        else:
            root = _top_path_origin(event_dir) or _report_as(event_dir)
            victim = _baseline_origin(event_dir, prefix)
            if victim is None or victim == root:
                victim = _top_rib_origin(event_dir)
            if victim is None or victim == root:
                victim = _any_baseline_origin(event_dir)
            if victim == root:
                victim = None
        if root is None:
            return None
    else:
        root = _leak_candidate(event_dir) or _report_as(event_dir)
        victim = None
        if root is None:
            return None
    if victim is not None and victim == root:
        victim = None
    return Spec(
        event_id=event_dir.name,
        anomaly_type=anomaly_type,
        prefix=prefix,
        root_asn=int(root),
        victim_asn=victim,
        caida_snapshot=snapshot,
    )


def template_for(anomaly_type: str) -> Path:
    """Patched template for the event type (cached)."""
    if anomaly_type == "type1":
        return type1.template_path()
    name = TEMPLATES[anomaly_type]
    original = config.SCRIPTS_DIR / name
    if not original.is_file():
        raise FileNotFoundError(f"template not found: {original}")
    config.CACHE_DIR.mkdir(parents=True, exist_ok=True)
    target = config.CACHE_DIR / f"_template_{anomaly_type}.py"
    if not target.is_file() or target.stat().st_mtime < original.stat().st_mtime:
        target.write_text(patch_source(original.read_text(encoding="utf-8")), encoding="utf-8")
    return target


def write_scenario(spec: Spec) -> Path:
    config.GENERATED_DIR.mkdir(parents=True, exist_ok=True)
    template = template_for(spec.anomaly_type)
    stem = config.GENERATED_DIR / f"replay_{spec.event_id}"
    stem.with_suffix(".json").write_text(
        json.dumps(asdict(spec), indent=2, ensure_ascii=False), encoding="utf-8"
    )
    shim = stem.with_suffix(".py")
    shim.write_text(
        SHIM.format(event_id=spec.event_id, anomaly_type=spec.anomaly_type,
                    template=str(template),
                    type1_hook=(type1.SHIM_TYPE1 if spec.anomaly_type == "type1" else "")),
        encoding="utf-8",
    )
    return shim


def batch(project_root: Path, limit: int | None = None) -> dict:
    events = sorted(p.name for p in (Path(project_root) / "data" / "events").iterdir() if p.is_dir())
    existing = {p.stem[7:] for p in config.SCRIPTS_DIR.glob("replay_*.py")}
    generated = {p.stem[7:] for p in config.GENERATED_DIR.glob("replay_*.py")} if config.GENERATED_DIR.is_dir() else set()
    built, skipped = [], []
    for name in events:
        if "_fa" in name or name in existing or name in generated:
            continue
        spec = build_spec(Path(project_root) / "data" / "events" / name)
        if spec is None:
            skipped.append(name)
            continue
        write_scenario(spec)
        built.append(name)
        if limit and len(built) >= limit:
            break
    return {"built": built, "skipped": skipped,
            "available": len(existing) + len(generated) + len(built)}


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Generate replay scenarios from event evidence")
    parser.add_argument("--project-root", default=str(config.PROJECT_ROOT))
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args()
    result = batch(Path(args.project_root), args.limit)
    print(f"built {len(result['built'])} scenarios; skipped {len(result['skipped'])}")
    print("total scenarios now:", result["available"])
    if result["skipped"]:
        print("skipped:", ", ".join(result["skipped"][:10]))
