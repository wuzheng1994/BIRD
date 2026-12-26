"""Calibrate the acceptance threshold (tau) per anomaly type.

The pooled threshold used to be the single number 0.396.  Hijack and leak replays
have different score distributions (leak counterfactuals are rarely 0), so the
module now stores one threshold per type, derived with Youden's J and checked
with leave-one-event-out.

    python -m replay_verify.calibration --csv <attribution_scores.csv> --out tau_table.json
    python -m replay_verify.calibration --show
"""

from __future__ import annotations

import argparse
import csv
import json
from datetime import date
from pathlib import Path

from . import config

CATEGORY_TO_TYPE = {
    "origin_hijack": "hijack",
    "type1_hijack": "hijack",
    "hijack": "hijack",
    "leak": "leak",
}


def load_rows(path: Path) -> list[dict]:
    rows = []
    with Path(path).open(encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            raw = (row.get("delta_c") or "").strip()
            if not raw:
                continue
            rows.append(
                {
                    "event": row["event_id"],
                    "category": row["event_category"],
                    "label": row["label"],
                    "delta_c": float(raw),
                }
            )
    return rows


def youden_threshold(correct: list[float], wrong: list[float]) -> tuple[float, float, float, float]:
    """Threshold maximising TPR - FPR, tie-broken towards higher thresholds."""
    if not correct or not wrong:
        raise ValueError("need at least one correct and one wrong score")
    candidates = sorted({*correct, *wrong})
    best = (-1.0, config.DEFAULT_TAU, 1.0, 1.0)
    for tau in candidates:
        tpr = sum(1 for value in correct if value >= tau) / len(correct)
        fpr = sum(1 for value in wrong if value >= tau) / len(wrong)
        j = tpr - fpr
        if j > best[0] + 1e-12 or (abs(j - best[0]) <= 1e-12 and tau > best[1]):
            best = (j, tau, tpr, fpr)
    return best[1], best[0], best[2], best[3]


def _group(rows: list[dict], category: str) -> list[dict]:
    return [row for row in rows if CATEGORY_TO_TYPE.get(row["category"]) == category]


def calibrate(rows: list[dict]) -> dict:
    result: dict = {"method": "youden-then-loeo", "generated_on": date.today().isoformat()}
    groups = {
        "hijack": _group(rows, "hijack"),
        "leak": _group(rows, "leak"),
        "all": rows,
    }
    table: dict[str, dict] = {}
    for name, group in groups.items():
        correct = [row["delta_c"] for row in group if row["label"] == "correct"]
        wrong = [row["delta_c"] for row in group if row["label"] == "wrong"]
        if not correct or not wrong:
            table[name] = {"tau": None, "reason": "insufficient_labels"}
            continue
        tau, j, tpr, fpr = youden_threshold(correct, wrong)
        table[name] = {
            "tau": round(tau, 3),
            "youden_j": round(j, 3),
            "tpr": round(tpr, 3),
            "fpr": round(fpr, 3),
            "n_correct": len(correct),
            "n_wrong": len(wrong),
            "n_events": len({row["event"] for row in group}),
        }
    result["tau_by_type"] = table

    # leave-one-event-out: how stable is the threshold?
    loeo = []
    for name, group in groups.items():
        events = sorted({row["event"] for row in group})
        if len(events) < 3:
            loeo.append({"group": name, "folds": len(events), "note": "too few events"})
            continue
        hits = 0
        for held_out in events:
            train = [row for row in group if row["event"] != held_out]
            test = [row for row in group if row["event"] == held_out]
            c_train = [r["delta_c"] for r in train if r["label"] == "correct"]
            w_train = [r["delta_c"] for r in train if r["label"] == "wrong"]
            if not c_train or not w_train:
                continue
            tau, *_ = youden_threshold(c_train, w_train)
            test_correct_ok = all(r["delta_c"] >= tau for r in test if r["label"] == "correct")
            test_wrong_ok = all(r["delta_c"] < tau for r in test if r["label"] == "wrong")
            hits += int(test_correct_ok and test_wrong_ok)
        loeo.append({"group": name, "folds": len(events), "events_fully_separated": hits})
    result["loeo"] = loeo
    return result


def load_table(path: Path | None = None) -> dict:
    path = Path(path or config.TAU_TABLE)
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def tau_for(anomaly_type: str, table: dict | None = None) -> float:
    table = table if table is not None else load_table()
    entry = (table.get("tau_by_type") or {}).get(anomaly_type) or {}
    tau = entry.get("tau")
    return float(tau) if tau is not None else config.DEFAULT_TAU


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Calibrate the replay acceptance threshold")
    parser.add_argument("--csv", type=Path, default=None,
                        help="attribution_scores.csv exported by the misattribution driver")
    parser.add_argument("--out", type=Path, default=None, help="where to write tau_table.json")
    parser.add_argument("--show", action="store_true", help="print the stored table")
    args = parser.parse_args(argv)

    if args.show:
        print(json.dumps(load_table(args.out), indent=2, ensure_ascii=False))
        return 0
    if args.csv is None:
        parser.error("--csv is required unless --show is used")

    payload = calibrate(load_rows(args.csv))
    out = Path(args.out) if args.out else config.TAU_TABLE
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    for name, entry in payload["tau_by_type"].items():
        print(f"{name:8s} tau={entry.get('tau')} J={entry.get('youden_j')} "
              f"events={entry.get('n_events')}")
    print("loeo:", payload["loeo"])
    print(f"written: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
