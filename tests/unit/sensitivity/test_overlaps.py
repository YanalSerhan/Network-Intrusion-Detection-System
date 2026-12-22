"""
Tests that the recorded overlaps still match what the sweep measured.

`UNSEPARABLE_BY_THRESHOLD` is prose, and prose about numbers goes stale
silently. It was written against a 49-case corpus and stayed unchanged when
the corpus grew to 110 — by which point it named five detectors and the data
said nine, and nothing anywhere would have said so. Only a notebook read it,
so there was no build step to notice.

This is that step. A detector overlaps when the loudest benign case at its
configured window fires at a threshold at or above the one the quietest
attack needs, which is the definition the module documents.
"""

import csv

import pytest
from sensitivity.detectors import shipped_value
from sensitivity.grid import THRESHOLDS
from sensitivity.overlaps import UNSEPARABLE_BY_THRESHOLD

from network_defender.shared.paths import PROJECT_ROOT

OUTCOMES = PROJECT_ROOT / "research" / "case_outcomes.csv"


def _overlapping() -> set[str]:
    """Return every detector whose ranges overlap at its configured window."""
    with OUTCOMES.open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))

    found = set()
    for detector in THRESHOLDS:
        window = float(shipped_value(detector, "time_window_seconds"))
        at_window = [
            row for row in rows
            if row["detector"] == detector and float(row["window_seconds"]) == window
            and row["highest_firing_threshold"].strip()
        ]
        firing = {
            expected: [
                int(row["highest_firing_threshold"])
                for row in at_window
                if row["expected"] == expected
            ]
            for expected in ("0", "1")
        }
        if firing["0"] and firing["1"] and max(firing["0"]) >= min(firing["1"]):
            found.add(detector)
    return found


@pytest.mark.skipif(not OUTCOMES.exists(), reason="sweep results are not committed here")
def test_every_recorded_overlap_is_measured() -> None:
    """A detector listed as unseparable must actually overlap."""
    measured = _overlapping()

    assert set(UNSEPARABLE_BY_THRESHOLD) <= measured, (
        "These detectors are recorded as unseparable but no longer overlap: "
        f"{sorted(set(UNSEPARABLE_BY_THRESHOLD) - measured)}. "
        "Remove them, or say what changed."
    )


@pytest.mark.skipif(not OUTCOMES.exists(), reason="sweep results are not committed here")
def test_every_measured_overlap_is_recorded() -> None:
    """An overlap the sweep finds must be written down with the signal that fixes it."""
    measured = _overlapping()

    assert measured <= set(UNSEPARABLE_BY_THRESHOLD), (
        "These detectors overlap but are not recorded: "
        f"{sorted(measured - set(UNSEPARABLE_BY_THRESHOLD))}. "
        "A threshold cannot fix them, so the signal that would belongs in "
        "sensitivity/overlaps.py before the next tuning pass refits a number."
    )


@pytest.mark.skipif(not OUTCOMES.exists(), reason="sweep results are not committed here")
def test_each_entry_names_a_detector_that_is_swept() -> None:
    """An entry for a detector with no threshold axis would describe nothing."""
    assert set(UNSEPARABLE_BY_THRESHOLD) <= set(THRESHOLDS)
