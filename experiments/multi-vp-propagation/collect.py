#!/usr/bin/env python3
"""Collect collector- and peer-preserving data for the multi-VP experiment."""

from __future__ import annotations

import argparse
import csv
import json
from datetime import datetime, timedelta
from itertools import groupby
from pathlib import Path
from typing import Any, Iterable


FIELDS = ["timestamp", "collector", "peer_asn", "peer_ip", "prefix", "as_path"]


def load_event(event_dir: Path, project_root: Path) -> dict[str, Any]:
    candidates = [event_dir / "root_cause_report.json", project_root / "event.json"]
    merged: dict[str, Any] = {}
    for path in reversed(candidates):
        if path.exists():
            with path.open("r", encoding="utf-8") as handle:
                value = json.load(handle)
            if isinstance(value, dict):
                merged.update(value)
    required = ("prefix", "start_time", "end_time")
    missing = [field for field in required if not merged.get(field)]
    if missing:
        raise ValueError(f"event metadata is missing: {', '.join(missing)}")
    return merged


def parse_datetime(value: str) -> datetime:
    normalized = value.strip().replace(" UTC", "")
    try:
        return datetime.fromisoformat(normalized)
    except ValueError as error:
        raise ValueError(f"unsupported event datetime: {value}") from error


def normalize_path(value: str) -> str:
    return " ".join(token for token, _ in groupby(value.split()) if token)


def stream_rows(
    *,
    from_time: str,
    until_time: str,
    collectors: list[str],
    record_type: str,
    element_type: str,
    prefix: str,
    cache_dir: Path,
) -> Iterable[dict[str, Any]]:
    try:
        import pybgpstream
    except ImportError as error:
        raise RuntimeError(
            "pybgpstream is required for collection; install requirements.txt "
            "inside the experiment environment"
        ) from error

    stream = pybgpstream.BGPStream(
        from_time=from_time,
        until_time=until_time,
        collectors=collectors,
        record_type=record_type,
        filter="prefix more " + prefix,
    )
    cache_dir.mkdir(parents=True, exist_ok=True)
    stream.set_data_interface_option("broker", "cache-dir", str(cache_dir))
    for record in stream.records():
        collector = str(getattr(record, "collector", "") or "")
        for element in record:
            if str(element.type) != element_type:
                continue
            fields = element.fields
            if "as-path" not in fields or "prefix" not in fields:
                continue
            path = normalize_path(fields["as-path"])
            if not path:
                continue
            yield {
                "timestamp": int(element.time),
                "collector": collector,
                "peer_asn": str(element.peer_asn or ""),
                "peer_ip": str(getattr(element, "peer_address", "") or ""),
                "prefix": fields["prefix"],
                "as_path": path,
            }


def write_rows(path: Path, rows: Iterable[dict[str, Any]]) -> int:
    unique: dict[tuple[Any, ...], dict[str, Any]] = {}
    for row in rows:
        key = tuple(row.get(field, "") for field in FIELDS)
        unique[key] = row
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(unique.values())
    temporary.replace(path)
    return len(unique)


def collect(
    project_root: Path,
    event_name: str,
    collectors: list[str],
    force: bool,
) -> None:
    event_dir = project_root / "data" / "events" / event_name
    if not event_dir.is_dir():
        raise FileNotFoundError(f"event directory not found: {event_dir}")
    metadata = load_event(event_dir, project_root)
    prefix = str(metadata["prefix"])
    start = parse_datetime(str(metadata["start_time"]))
    end = parse_datetime(str(metadata["end_time"]))
    if end <= start:
        raise ValueError("end_time must be later than start_time")

    output_dir = event_dir / "multi_vp"
    cache_dir = output_dir / "cache"
    jobs = [
        (
            "rib_history.csv",
            start - timedelta(hours=16),
            start - timedelta(hours=8),
            "ribs",
            "R",
        ),
        (
            "rib_before_incident.csv",
            start - timedelta(hours=6),
            start,
            "updates",
            "A",
        ),
        (
            "rib_after_incident.csv",
            start,
            end,
            "updates",
            "A",
        ),
    ]
    for filename, from_time, until_time, record_type, element_type in jobs:
        output = output_dir / filename
        if output.exists() and not force:
            print(f"Skipping existing experimental dataset: {output}")
            continue
        rows = stream_rows(
            from_time=from_time.strftime("%Y-%m-%d %H:%M:%S"),
            until_time=until_time.strftime("%Y-%m-%d %H:%M:%S"),
            collectors=collectors,
            record_type=record_type,
            element_type=element_type,
            prefix=prefix,
            cache_dir=cache_dir / record_type,
        )
        count = write_rows(output, rows)
        print(f"Saved {count} rows from {len(collectors)} collectors to {output}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Collect isolated multi-VP BGP experiment data"
    )
    parser.add_argument("--event-name", required=True)
    parser.add_argument("--project-root", default=None)
    parser.add_argument(
        "--collectors",
        nargs="+",
        default=["rrc00", "rrc01", "route-views2"],
        help="BGPStream collector names",
    )
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    module_dir = Path(__file__).resolve().parent
    project_root = (
        Path(args.project_root).resolve()
        if args.project_root
        else module_dir.parents[1]
    )
    collect(project_root, args.event_name, args.collectors, args.force)


if __name__ == "__main__":
    main()
