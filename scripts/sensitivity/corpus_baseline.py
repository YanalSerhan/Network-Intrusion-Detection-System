"""
Ordinary traffic, and the one detector with no numeric threshold.

Data Setup:  Nothing.
Data Input:  None.
Data Output: Labelled cases with no attack shape at all.

`SuspiciousPortDetector` is here rather than in the sweep because it has no
threshold to sweep: it matches a port list an analyst edits, so its operating
point is a set, not a number. Its two cases still earn their place — they are
what the default-configuration table reports it against, and the IRC case is a
reminder that "suspicious port" is a statement about a site's policy rather
than about the packet.
"""

from typing import Any

from pcap_scenarios.baseline import benign as ordinary_traffic
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

from sensitivity.case import Case, attack, benign
from sensitivity.hosts import C2_SERVER, COMPROMISED_HOST, WORKSTATION
from sensitivity.timing import spread

FAMILY = "baseline"

BACKDOOR_PORT = 4444
IRC_PORT = 6667


def _connections(src: str, dst: str, port: int, count: int, seconds: float) -> list[Any]:
    """A handful of connections to one destination port."""
    return spread(
        [Ether() / IP(src=src, dst=dst) / TCP(dport=port, flags="S") for _ in range(count)],
        seconds,
    )


def cases() -> list[Case]:
    """Return the baseline cases, positive and negative."""
    return [
        attack(
            "backdoor_port_4444",
            {"SuspiciousPortDetector"},
            lambda: _connections(COMPROMISED_HOST, C2_SERVER, BACKDOOR_PORT, 3, 30.0),
            "Three connections to a port associated with backdoor tooling.",
            FAMILY,
        ),
        benign(
            "irc_client_6667",
            lambda: _connections(WORKSTATION, C2_SERVER, IRC_PORT, 2, 30.0),
            "An IRC client on the default port. On the shipped list, so this "
            "is an unavoidable false positive until the list is edited — "
            "which is what makes the list a policy decision.",
            FAMILY,
        ),
        benign(
            "ordinary_traffic",
            ordinary_traffic,
            "A DNS lookup, a page load, a TLS connection and a ping, reused "
            "from the golden fixtures. Anything firing here is firing on "
            "nothing at all.",
            FAMILY,
        ),
            attack(
            "backdoor_port_31337",
            {"SuspiciousPortDetector"},
            lambda: _connections(COMPROMISED_HOST, C2_SERVER, 31337, 4, 20.0),
            "The other classic listener. Present so the detector is shown to "
            "carry its whole port list rather than one entry of it.",
            FAMILY,
        ),
        attack(
            "backdoor_port_4445",
            {"SuspiciousPortDetector"},
            lambda: _connections(COMPROMISED_HOST, C2_SERVER, 4445, 3, 15.0),
            "The neighbouring port to the common one — the list has both, "
            "and an off-by-one in reading it would show up here.",
            FAMILY,
        ),
        benign(
            "webapp_high_port_8081",
            lambda: _connections(WORKSTATION, C2_SERVER, 8081, 12, 30.0),
            "An ordinary application on a high port. A detector matching on "
            "\"unusual-looking number\" rather than on its list would raise it.",
            FAMILY,
        ),
        benign(
            "ephemeral_client_traffic",
            lambda: _connections(WORKSTATION, C2_SERVER, 9200, 8, 25.0),
            "A search client on its service port: a second control, so the "
            "benign side of this detector is not a single sample.",
            FAMILY,
        ),
    ]
