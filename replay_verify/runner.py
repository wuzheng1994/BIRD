"""Run one replay hypothesis and read its consistency numbers back."""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from . import config
from .patcher import ReplayConfig


@dataclass
class ReplayResult:
    asn: int
    ok: bool
    similarity: float | None = None
    coverage: float | None = None
    observed_pairs: int | None = None
    covered_pairs: int | None = None
    first_hop_coverage: float | None = None
    quality_flags: tuple[str, ...] = ()
    output_dir: Path | None = None
    error: str | None = None
    counterfactual_similarity: float | None = None
    delta_c: float | None = None

    def score(self) -> float | None:
        """Paper metric when available, otherwise the case similarity."""
        if self.delta_c is not None:
            return self.delta_c
        return self.similarity

    def as_dict(self) -> dict:
        return {
            "as": self.asn,
            "ok": self.ok,
            "case_similarity": self.similarity,
            "counterfactual_similarity": self.counterfactual_similarity,
            "delta_c": self.delta_c,
            "score": self.score(),
            "coverage": self.coverage,
            "observed_pairs": self.observed_pairs,
            "covered_pairs": self.covered_pairs,
            "first_hop_coverage": self.first_hop_coverage,
            "quality_flags": list(self.quality_flags),
            "output_dir": str(self.output_dir) if self.output_dir else None,
            "error": self.error,
        }


def _env() -> dict[str, str]:
    env = os.environ.copy()
    # Import the bundle's bgpy, not whatever the caller's environment has.
    env["PYTHONPATH"] = str(config.SCRIPTS_DIR)
    return env


def run_hypothesis(
    event_name: str,
    hypothesis_as: int,
    replay_script: Path,
    replay_cfg: ReplayConfig,
    *,
    project_root: Path,
    timeout: int = 1800,
    remove_cause: bool = False,
    clean: bool = False,
) -> ReplayResult:
    suffix = "cf" if remove_cause else f"as_{hypothesis_as}"
    out_dir = config.RUNS_DIR / event_name / suffix
    out_dir.mkdir(parents=True, exist_ok=True)
    env = _env()
    env["INJECT_AS"] = str(hypothesis_as)
    if remove_cause:
        env["REMOVE_CAUSE"] = "1"
    if clean:
        env["CLEAN_VERIFY"] = "1"
    source = replay_script.read_text(encoding="utf-8", errors="ignore")
    cmd = [
        str(config.PYTHON),
        str(replay_script),
        "--events-root", str(config.events_root_for(project_root, event_name)),
        "--caida-cache-dir", str(config.caida_cache_dir()),
        "--output-dir", str(out_dir),
    ]
    if clean:
        if "--pre-rib-export-tree-mode" in source:
            cmd += ["--pre-rib-export-tree-mode", "off"]
        if "--leak-stage-anchor-mode" in source:
            cmd += ["--leak-stage-anchor-mode", "off"]
    try:
        proc = subprocess.run(
            cmd, cwd=str(config.SCRIPTS_DIR), env=env,
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return ReplayResult(asn=hypothesis_as, ok=False, output_dir=out_dir,
                            error=f"timeout after {timeout}s")
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-3:]
        return ReplayResult(asn=hypothesis_as, ok=False, output_dir=out_dir,
                            error=" | ".join(tail) or f"exit {proc.returncode}")
    return _read_result(hypothesis_as, out_dir)


def _read_result(asn: int, out_dir: Path) -> ReplayResult:
    path = out_dir / "similarity_vs_real_rib.json"
    if not path.is_file():
        return ReplayResult(asn=asn, ok=False, output_dir=out_dir,
                            error="similarity_vs_real_rib.json missing")
    data = json.loads(path.read_text(encoding="utf-8"))
    coverage = data.get("coverage") or {}
    counts = data.get("counts") or {}
    quality = data.get("evaluation_quality") or {}
    similarity = (data.get("similarity") or {}).get(
        "mean_observed_path_similarity_including_uncovered"
    )
    return ReplayResult(
        asn=asn,
        ok=bool(data.get("available", True)),
        similarity=None if similarity is None else float(similarity),
        coverage=coverage.get("observed_receiver_coverage"),
        observed_pairs=counts.get("observed_receiver_prefix_pairs"),
        covered_pairs=counts.get("covered_observed_receiver_prefix_pairs"),
        first_hop_coverage=coverage.get("observed_first_hop_coverage"),
        quality_flags=tuple(quality.get("quality_flags") or ()),
        output_dir=out_dir,
        error=None if data.get("available", True) else data.get("unavailable_reason"),
    )
