"""
Port-fanout cases: the scans.

Data Setup:  Nothing.
Data Input:  None.
Data Output: Positive cases for the two breadth detectors.

The pair of detectors is the point. `TcpPortScanDetector` counts breadth over
any TCP packet; `SynScanDetector` counts it over half-open probes only. So the
ACK, FIN, Xmas and NULL scans are positive for the first and *negative* for
the second: firing there would mean the SYN filter had been weakened.

Duration is varied as deliberately as breadth. A scan of twenty ports over
four minutes and the same twenty over twenty seconds are different findings,
and only the first needs a window long enough to hold it.
"""

from sensitivity.benign_recon import cases as benign_cases
from sensitivity.case import Case, attack
from sensitivity.hosts import ATTACKER
from sensitivity.traffic_recon import BOTH_SCANS, FAMILY, fanout


def cases() -> list[Case]:
    """Return every port-fanout case, positive and negative."""
    return attacks() + benign_cases()


def attacks() -> list[Case]:
    """Return every recon case a detector should fire on."""
    return [
        attack(
            "scan_stealth_12ports",
            BOTH_SCANS,
            lambda: fanout(ATTACKER, list(range(1000, 1012)), "S", 120.0),
            "Low-and-slow scan: twelve ports over two minutes, which any "
            "window shorter than the scan cannot accumulate.",
            FAMILY,
        ),
        attack(
            "scan_moderate_25ports",
            BOTH_SCANS,
            lambda: fanout(ATTACKER, list(range(1000, 1025)), "S", 20.0),
            "An unhurried scan at a rate a default configuration should catch.",
            FAMILY,
        ),
        attack(
            "scan_aggressive_60ports",
            BOTH_SCANS,
            lambda: fanout(ATTACKER, list(range(1000, 1060)), "S", 3.0),
            "A loud scan: sixty ports in three seconds.",
            FAMILY,
        ),
        attack(
            "scan_ack_25ports",
            {"TcpPortScanDetector"},
            lambda: fanout(ATTACKER, list(range(1000, 1025)), "A", 15.0),
            "An ACK scan maps firewall rules without a handshake. Breadth "
            "sees it; the SYN detector correctly does not, and firing there "
            "would mean the SYN filter had been weakened.",
            FAMILY,
        ),
        attack(
            "scan_fin_30ports",
            {"TcpPortScanDetector"},
            lambda: fanout(ATTACKER, list(range(2000, 2030)), "F", 18.0),
            "A FIN scan: no handshake, so a closed port answers RST and an "
            "open one stays silent. Breadth sees it; the SYN detector must "
            "not, for the same reason it must not see the ACK scan.",
            FAMILY,
        ),
        attack(
            "scan_xmas_30ports",
            {"TcpPortScanDetector"},
            lambda: fanout(ATTACKER, list(range(2000, 2030)), "FPU", 18.0),
            "An Xmas scan — FIN, PSH and URG set together. A flag combination "
            "no stack produces in ordinary traffic, and still not a SYN.",
            FAMILY,
        ),
        attack(
            "scan_null_30ports",
            {"TcpPortScanDetector"},
            lambda: fanout(ATTACKER, list(range(2000, 2030)), "", 18.0),
            "A NULL scan: no flags at all. The third of the stealth trio, "
            "present so breadth is shown to carry all of them and the SYN "
            "filter is shown to carry none.",
            FAMILY,
        ),
        attack(
            "scan_slow_20ports_240s",
            BOTH_SCANS,
            lambda: fanout(ATTACKER, list(range(3000, 3020)), "S", 240.0),
            "Twenty ports over four minutes. Detectable only once the window "
            "is long enough to hold the whole scan, so this is the case that "
            "separates the window axis from the threshold axis.",
            FAMILY,
        ),
        attack(
            "scan_wide_120ports",
            BOTH_SCANS,
            lambda: fanout(ATTACKER, list(range(1000, 1120)), "S", 6.0),
            "A full service-range sweep: the ceiling case, so a threshold "
            "raised past the aggressive scan can still be shown to catch "
            "something.",
            FAMILY,
        ),
        attack(
            "scan_randomised_45ports",
            BOTH_SCANS,
            lambda: fanout(
                ATTACKER,
                [1024 + (index * 2731) % 64000 for index in range(45)],
                "S",
                25.0,
            ),
            "Ports visited out of order rather than ascending. Breadth is "
            "order-free, so this must score the same as a sequential scan — "
            "if it does not, the detector is keying on adjacency by accident.",
            FAMILY,
        ),
    ]
