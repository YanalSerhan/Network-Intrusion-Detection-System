"""
Consolidate the sweep into one headline results table.

Data Setup:  None; reads the committed sweep and rebuilds the corpus in memory.
Data Input:  research/sweep_metrics.csv.
Data Output: research/detection_results.csv.

Usage:
    uv run python scripts/run_results_digest.py [--output-dir DIR]

`sweep_metrics.csv` holds 791 grid points, which is the right shape for
choosing a threshold and the wrong shape for reporting a result: nobody reads
a detector's precision off a curve. This takes the one row per detector that
describes the configuration the system actually ships with, and adds the
detector the sweep cannot cover — `SuspiciousPortDetector` operates on a port
list, so it has no axis to sweep and would otherwise be absent from its own
results table.

See docs/RESULTS.md for the published figures and what they do and do not
establish.
"""

import argparse
import csv
import math
from pathlib import Path
from typing import Any

from sensitivity.analysis import load_metrics, shipped_operating_points
from sensitivity.corpus import CORPUS
from sensitivity.detectors import build, shipped_value
from sensitivity.grid import EVALUATION_INTERVAL, THRESHOLDS, UNSWEPT
from sensitivity.harness import parse_case, replay
from sensitivity.metrics import Confusion

DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parent.parent / "research"

FIELDS = [
    "detector", "parameter", "threshold", "window_seconds",
    "true_positives", "false_positives", "false_negatives", "true_negatives",
    "precision", "recall", "false_positive_rate", "f1",
]

#: Matches the sweep's rounding, so a digest figure and the grid point it came
#: from are the same number rather than two roundings of it.
PLACES = 6


def _cell(value: Any) -> Any:
    """Round a float, leave an undefined rate empty rather than calling it zero."""
    if value is None or (isinstance(value, float) and math.isnan(value)):
        return ""
    return round(value, PLACES) if isinstance(value, float) else value


def _swept_rows() -> list[dict[str, Any]]:
    """
    Return the shipped operating point of every swept detector.

    Returns:
        One row per detector in `grid.THRESHOLDS`.
    """
    points = shipped_operating_points(load_metrics())
    return [
        {"detector": name} | {field: _cell(row[field]) for field in FIELDS[1:]}
        for name, row in points.iterrows()
    ]


def _unswept_row(name: str) -> dict[str, Any]:
    """
    Measure a detector that has no threshold to sweep.

    Built and replayed at its shipped configuration over the same corpus the
    sweep uses, so its row is comparable with the others rather than being a
    differently-derived number printed in the same table.

    Args:
        name: Detector class name.

    Returns:
        One results row.
    """
    tally = Confusion()
    for case in CORPUS:
        detector = build(name)
        fired = bool(replay(detector, parse_case(case), EVALUATION_INTERVAL))
        tally = tally.record(name in case.expected, fired)
    return {
        "detector": name,
        "parameter": "suspicious_ports",
        "threshold": len(shipped_value(name, "suspicious_ports")),
        "window_seconds": "",
        "true_positives": tally.true_positives,
        "false_positives": tally.false_positives,
        "false_negatives": tally.false_negatives,
        "true_negatives": tally.true_negatives,
        "precision": _cell(tally.precision),
        "recall": _cell(tally.recall),
        "false_positive_rate": _cell(tally.false_positive_rate),
        "f1": _cell(tally.f1),
    }


def main() -> None:
    """Write the headline results table."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)

    rows = _swept_rows() + [_unswept_row(name) for name in UNSWEPT]
    rows.sort(key=lambda row: str(row["detector"]))

    positives = sum(1 for case in CORPUS if case.is_positive)
    print(
        f"corpus: {len(CORPUS)} cases, {positives} positive, "
        f"{len(CORPUS) - positives} benign"
    )
    print(f"detectors: {len(THRESHOLDS)} swept + {len(UNSWEPT)} unswept")

    path = args.output_dir / "detection_results.csv"
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS, restval="")
        writer.writeheader()
        writer.writerows(rows)
    print(f"{path.name:24s} {len(rows):4,d} rows  {path.stat().st_size:>8,d} bytes")


if __name__ == "__main__":
    main()
