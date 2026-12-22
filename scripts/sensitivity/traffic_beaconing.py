"""
How timer-driven traffic is built.

Data Setup:  Nothing.
Data Input:  A source, a destination, a count, an interval and a jitter.
Data Output: Stamped packets.

One builder for malware and for the software that also runs on a timer. The
jitter argument is the only difference between them, which is the finding
these cases exist to report.
"""

from typing import Any

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

from sensitivity.timing import cadence

FAMILY = "beaconing"

#: Every case here runs over TLS, which is what both malware and telemetry
#: agents use. The detector does not look at the port, so varying it would
#: only add a column nothing reads.
HTTPS_PORT = 443


def timer(src: str, dst: str, count: int, interval: float, jitter: float = 0.0) -> list[Any]:
    """One source contacting one destination on a schedule."""
    return cadence(
        [Ether() / IP(src=src, dst=dst) / TCP(dport=HTTPS_PORT, flags="S") for _ in range(count)],
        interval,
        jitter,
    )
