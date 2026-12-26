"""Paths and constants for replay verification."""

from __future__ import annotations

import os
import sys
from pathlib import Path

MODULE_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = MODULE_ROOT.parent

# BGPy bundle: simulation scripts, event RIB inputs and the CAIDA cache.
BUNDLE_ROOT = Path(os.environ.get("REPLAY_BUNDLE", MODULE_ROOT)).expanduser().resolve()
SCRIPTS_DIR = BUNDLE_ROOT / "02_reproduction_code"
BUNDLE_EVENTS = BUNDLE_ROOT / "01_24_anomaly_events" / "events"
CAIDA_CACHE = BUNDLE_ROOT / "01_24_anomaly_events" / "caida_cache"
PYTHON = Path(os.environ.get("REPLAY_PYTHON", sys.executable)).expanduser()

# Where patched replay scripts and simulation outputs are cached.
CACHE_DIR = Path(os.environ.get("REPLAY_CACHE", MODULE_ROOT / ".cache"))
GENERATED_DIR = Path(os.environ.get("REPLAY_GENERATED", MODULE_ROOT / "generated"))
RUNS_DIR = Path(os.environ.get("REPLAY_RUNS", MODULE_ROOT / "runs"))

# Verification policy.
DEFAULT_CANDIDATES = 5
DEFAULT_TAU = 0.396  # fallback when no calibrated table is present
TAU_TABLE = MODULE_ROOT / "tau_table.json"  # per-type thresholds (calibration.py)
MIN_COVERAGE = 0.20  # below this the replay is inconclusive, not negative

COUNTERFACTUAL_EPSILON = 0.05  # below this S_cf is too small to divide by
DEFAULT_MARGIN = 0.05  # minimum score gap between winner and report for override
SIMILARITY_EPS = 1e-9  # two candidates closer than this count as identical

RIB_FILES = (
    "history_rib.csv",
    "rib_before_incident.csv",
    "rib_after_incident.csv",
)


def event_dir(project_root: Path, event_name: str) -> Path:
    return Path(project_root) / "data" / "events" / event_name


def caida_cache_dir() -> Path:
    if os.environ.get("REPLAY_CAIDA"):
        return Path(os.environ["REPLAY_CAIDA"]).expanduser().resolve()
    return max(
        (CAIDA_CACHE, PROJECT_ROOT / "data" / "caida_cache"),
        key=lambda path: sum(1 for _ in path.glob("CAIDAASGraph*.txt")),
    )


def events_root_for(project_root: Path, event_name: str) -> Path:
    """Prefer event-local RIB CSVs, else the bundled delivery."""
    local = event_dir(project_root, event_name)
    if all((local / name).is_file() for name in RIB_FILES):
        return Path(project_root) / "data" / "events"
    bundled = BUNDLE_EVENTS / event_name
    if bundled.is_dir():
        return BUNDLE_EVENTS
    raise FileNotFoundError(
        f"no RIB inputs for {event_name}: looked in {local} and {BUNDLE_EVENTS}"
    )
