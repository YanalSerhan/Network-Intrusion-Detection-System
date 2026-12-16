"""
The manifest is the recipe the committed results were produced from.

If a slice's expected label drifts from a real category, or a time window loses
an endpoint, the pipeline would still run and quietly score against nonsense.
These keep the recipe honest.
"""

import re

from crossval.taxonomy import DETECTOR_CATEGORY
from realtraffic.manifest import SLICES, SOURCE


def test_slice_names_are_unique() -> None:
    """The name is the output stem and the results key; collisions overwrite."""
    names = [s.name for s in SLICES]

    assert len(names) == len(set(names))


def test_exactly_one_benign_baseline() -> None:
    """The false-positive finding rests on there being a labelled-benign slice."""
    benign = [s for s in SLICES if s.expected is None]

    assert len(benign) == 1


def test_every_expected_category_is_one_a_detector_can_raise() -> None:
    """A slice expecting a category no detector maps to could never pass."""
    reachable = set(DETECTOR_CATEGORY.values())

    for spec in SLICES:
        if spec.expected is not None:
            assert spec.expected in reachable, f"{spec.name} expects an unreachable category"


def test_a_time_window_has_both_ends_or_neither() -> None:
    """Editcap needs -A and -B together; one without the other is a silent no-op."""
    for spec in SLICES:
        assert bool(spec.start_utc) == bool(spec.end_utc), f"{spec.name} has half a window"


def test_the_source_checksum_is_a_sha256() -> None:
    """A malformed digest would fail every download with a confusing error."""
    assert re.fullmatch(r"[0-9a-f]{64}", SOURCE.sha256)
