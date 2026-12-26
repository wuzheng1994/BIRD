from __future__ import annotations

import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path


MODULE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MODULE_DIR))

import analyze as analyze_module  # noqa: E402
from vp_model import Observation, as_path  # noqa: E402


def row(
    path: str,
    *,
    collector: str = "rrc00",
    peer_asn: str = "65000",
    peer_ip: str = "192.0.2.1",
    prefix: str = "203.0.113.0/24",
) -> Observation:
    return Observation(
        timestamp=120.0,
        collector=collector,
        peer_asn=peer_asn,
        peer_ip=peer_ip,
        prefix=prefix,
        path=as_path(path),
    )


def write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    fields = ["timestamp", "collector", "peer_asn", "peer_ip", "prefix", "as_path"]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


class BaselineMatchingTests(unittest.TestCase):
    def test_matches_only_same_vp_and_supports_supernet(self) -> None:
        baseline = [
            row("30 10", prefix="203.0.113.0/23"),
            row(
                "30 20",
                collector="rrc01",
                peer_ip="192.0.2.2",
                prefix="203.0.113.0/24",
            ),
        ]
        after = [
            row("30 20"),
            row(
                "30 20",
                collector="rrc01",
                peer_ip="192.0.2.2",
            ),
        ]
        selected, summary = analyze_module.select_changed_observations(
            after, baseline, include_unchanged=False
        )
        self.assertEqual(selected, [after[0]])
        self.assertEqual(summary["changed"], 1)
        self.assertEqual(summary["unchanged"], 1)


class LegacyIntegrationTests(unittest.TestCase):
    def test_existing_event_data_degrades_explicitly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            event_dir = Path(directory)
            report = {
                "prefix": "203.0.113.0/24",
                "start_time": "2026-08-01 00:00:00",
                "end_time": "2026-08-01 00:10:00",
                "anomaly_type": "route_leak",
                "root_cause": {"leaking_as": 20},
            }
            (event_dir / "root_cause_report.json").write_text(
                json.dumps(report), encoding="utf-8"
            )
            legacy_fields = ["timestamp", "prefix", "peer_asn", "as_path"]
            with (event_dir / "rib_after_incident.csv").open(
                "w", encoding="utf-8", newline=""
            ) as handle:
                writer = csv.DictWriter(handle, fieldnames=legacy_fields)
                writer.writeheader()
                writer.writerow(
                    {
                        "timestamp": 120,
                        "prefix": "203.0.113.0/24",
                        "peer_asn": 65000,
                        "as_path": "30 20",
                    }
                )
            before_fields = ["prefix", "peer_asn", "as_path"]
            with (event_dir / "rib_before_incident.csv").open(
                "w", encoding="utf-8", newline=""
            ) as handle:
                writer = csv.DictWriter(handle, fieldnames=before_fields)
                writer.writeheader()
                writer.writerow(
                    {
                        "prefix": "203.0.113.0/24",
                        "peer_asn": 65000,
                        "as_path": "30 10",
                    }
                )

            result = analyze_module.analyze(event_dir, 60, 500, 17, False)

        self.assertEqual(result["input"]["mode"], "legacy_degraded")
        self.assertEqual(result["data_summary"]["collector_count"], 1)
        self.assertEqual(result["data_summary"]["vp_count"], 1)
        self.assertEqual(
            result["data_summary"]["deduplicated_root_related_sample_count"], 1
        )
        self.assertIn("propagation_edge_probabilities", result)
        self.assertIn("edge_anomaly_probabilities", result)
        self.assertIn("observed_path_propagation_probabilities", result)
        self.assertTrue(
            any("degraded VP identity" in warning for warning in result["warnings"])
        )


if __name__ == "__main__":
    unittest.main()
