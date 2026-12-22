"""
Volumetric cases: the floods themselves.

Data Setup:  Nothing.
Data Input:  None.
Data Output: Positive cases for the three flood detectors.

The flood detectors key on the *destination*, for the reason `counting` gives:
a flood is usually distributed, so no single source tally ever crosses a
threshold. The cost of that choice is in `benign_floods`, where a web server
accepting three hundred connections and a SYN flood aimed at it produce the
same per-destination count.

Each detector gets a light case just over the shipped threshold, a moderate
one at the volume it targets, and a ceiling case, so a threshold raised past
the moderate flood can still be shown to catch something.
"""

from sensitivity.benign_floods import cases as benign_cases
from sensitivity.case import Case, attack
from sensitivity.hosts import client_range
from sensitivity.traffic_floods import FAMILY, icmp_burst, syn_burst, udp_burst


def cases() -> list[Case]:
    """Return every volumetric case, positive and negative."""
    return attacks() + benign_cases()


def attacks() -> list[Case]:
    """Return every floods case a detector should fire on."""
    return [
        attack(
            "syn_flood_moderate",
            {"SynFloodDetector"},
            lambda: syn_burst(150, 3.0),
            "A modest SYN flood, at the volume the shipped threshold targets.",
            FAMILY,
        ),
        attack(
            "syn_flood_heavy",
            {"SynFloodDetector"},
            lambda: syn_burst(700, 2.0),
            "A flood no threshold in the sweep should miss.",
            FAMILY,
        ),
        attack(
            "udp_flood_moderate",
            {"UdpFloodDetector"},
            lambda: udp_burst(client_range(1)[0], 250, 3.0),
            "A single-source UDP flood at the shipped threshold's volume.",
            FAMILY,
        ),
        attack(
            "udp_flood_heavy",
            {"UdpFloodDetector"},
            lambda: udp_burst(client_range(1)[0], 900, 2.0),
            "A saturating UDP flood: the ceiling case, present so a threshold "
            "raised past the moderate flood can still be shown to catch something.",
            FAMILY,
        ),
        attack(
            "icmp_flood_moderate",
            {"IcmpFloodDetector"},
            lambda: icmp_burst(client_range(1)[0], 60, 3.0),
            "A ping flood just over the shipped threshold.",
            FAMILY,
        ),
        attack(
            "icmp_flood_heavy",
            {"IcmpFloodDetector"},
            lambda: icmp_burst(client_range(1)[0], 300, 2.0),
            "A ping flood an order of magnitude over it.",
            FAMILY,
        ),
        attack(
            "syn_flood_light",
            {"SynFloodDetector"},
            lambda: syn_burst(55, 1.0),
            "A flood only just over the shipped threshold. The case that "
            "shows what the top of the range costs: every threshold above "
            "60 misses it, and the busy web server is the reason one might "
            "be tempted to go there.",
            FAMILY,
        ),
        attack(
            "syn_flood_sustained_slow",
            {"SynFloodDetector"},
            lambda: syn_burst(240, 12.0),
            "Twenty connections a second held for twelve seconds — under "
            "the threshold in any one-second window and far over it in a "
            "ten-second one. A flood the window axis decides, not the "
            "threshold axis.",
            FAMILY,
        ),
        attack(
            "udp_flood_light",
            {"UdpFloodDetector"},
            lambda: udp_burst(client_range(1)[0], 95, 1.0),
            "A UDP flood between the VoIP stream's peak and the moderate "
            "flood, inside the range the sweep deliberately samples finely.",
            FAMILY,
        ),
        attack(
            "udp_amplification_reflected",
            {"UdpFloodDetector"},
            lambda: udp_burst(client_range(1)[0], 400, 2.5),
            "Reflected amplification: large responses arriving from one "
            "resolver at a victim that never asked. Volumetrically a flood, "
            "and sourced from infrastructure rather than an attacker.",
            FAMILY,
        ),
        attack(
            "icmp_flood_light",
            {"IcmpFloodDetector"},
            lambda: icmp_burst(client_range(1)[0], 26, 1.0),
            "A ping flood a few packets over the shipped threshold, where "
            "the monitoring sweep below sits a few packets under it.",
            FAMILY,
        ),
        attack(
            "icmp_smurf_amplified",
            {"IcmpFloodDetector"},
            lambda: icmp_burst(client_range(1)[0], 500, 2.0),
            "A smurf-style amplified echo flood: the ICMP ceiling case.",
            FAMILY,
        ),
    ]
