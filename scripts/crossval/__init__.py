"""
Cross-validation of Network Defender against a second, independent IDS.

The detectors are tuned and tested against one synthetic corpus, by one
author, so "the suite is green" means only that the system agrees with itself.
This package replays that same corpus through Suricata -- a separate,
widely deployed engine with a different detection model -- and compares what
each one concludes about identical packets.

It is deliberately not a scoreboard. The corpus was built to Network
Defender's operating points and Suricata is configured to the same points, so
a detection-count "win" would measure nothing. What it does show is three
things a count cannot: where an independent engine corroborates a detection,
where a stateless signature cannot disambiguate traffic a stateful detector
can, and where a whole attack class cannot be written as a signature at all.

See docs/CROSS_VALIDATION.md for the method and what it does and does not
establish.
"""

from crossval.taxonomy import (
    DETECTOR_CATEGORY,
    GROUND_TRUTH,
    STRUCTURAL_GAPS,
    SURICATA_SID_CATEGORY,
    AttackCategory,
)

__all__ = [
    "DETECTOR_CATEGORY",
    "GROUND_TRUTH",
    "STRUCTURAL_GAPS",
    "SURICATA_SID_CATEGORY",
    "AttackCategory",
]
