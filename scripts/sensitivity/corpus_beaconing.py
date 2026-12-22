"""
Timer-driven cases: malware calling home.

Data Setup:  Nothing.
Data Input:  None.
Data Output: Positive cases for the beaconing detector.

Regularity is the whole signal. The intervals run from five seconds to five
minutes, and one case jitters deliberately but stays inside the variance
tolerance — malware that jitters to evade is the reason the tolerance is a
parameter rather than an equality test.

Note the interaction with the window axis: a five-minute beacon only has
enough connections to qualify when the window is an hour, which is what the
detector configures.
"""

from sensitivity.benign_beaconing import cases as benign_cases
from sensitivity.case import Case, attack
from sensitivity.hosts import C2_SERVER, COMPROMISED_HOST
from sensitivity.traffic_beaconing import FAMILY, timer


def cases() -> list[Case]:
    """Return every timer-driven case, positive and negative."""
    return attacks() + benign_cases()


def attacks() -> list[Case]:
    """Return every beaconing case a detector should fire on."""
    return [
        attack(
            "beacon_5s_30",
            {"BeaconingDetector"},
            lambda: timer(COMPROMISED_HOST, C2_SERVER, 30, 5.0),
            "A fast beacon: thirty check-ins five seconds apart. The only "
            "positive short enough for a short window to accumulate.",
            FAMILY,
        ),
        attack(
            "beacon_30s_18_jittered",
            {"BeaconingDetector"},
            lambda: timer(COMPROMISED_HOST, C2_SERVER, 18, 30.0, 0.06),
            "A beacon with light jitter, still inside the variance tolerance "
            "— malware adding a little noise to evade exactly this detector.",
            FAMILY,
        ),
        attack(
            "beacon_60s_20",
            {"BeaconingDetector"},
            lambda: timer(COMPROMISED_HOST, C2_SERVER, 20, 60.0),
            "A one-minute beacon over twenty minutes: the interval the "
            "shipped hour-long window was chosen for.",
            FAMILY,
        ),
        attack(
            "beacon_120s_14",
            {"BeaconingDetector"},
            lambda: timer(COMPROMISED_HOST, C2_SERVER, 14, 120.0),
            "A two-minute callback interval: fourteen connections an hour, "
            "which is above the shipped count threshold only because the "
            "window is an hour.",
            FAMILY,
        ),
        attack(
            "beacon_300s_12",
            {"BeaconingDetector"},
            lambda: timer(COMPROMISED_HOST, C2_SERVER, 12, 300.0),
            "A five-minute beacon — the slowest in the corpus, and the case "
            "that decides how far the count threshold can be raised.",
            FAMILY,
        ),
        attack(
            "beacon_10s_45_jittered",
            {"BeaconingDetector"},
            lambda: timer(COMPROMISED_HOST, C2_SERVER, 45, 10.0, jitter=0.08),
            "A fast beacon with deliberate jitter kept just inside the "
            "variance tolerance. Malware that jitters to evade is the reason "
            "the tolerance is a parameter rather than an equality test.",
            FAMILY,
        ),
    ]
