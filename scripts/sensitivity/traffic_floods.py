"""
How volumetric traffic is built.

Data Setup:  Nothing.
Data Input:  A source, a count and a duration.
Data Output: Stamped packets.

Shared by the flood cases and by the busy hosts that look like the victim of
one, because the whole point of those negatives is that they are built the
same way: the same builder, a different rate and a different source. Given
their own builder, a difference between a flood and a busy server could hide
in the construction rather than in the traffic.
"""

from typing import Any

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether

from sensitivity.hosts import EDGE_SERVER, EPHEMERAL_BASE, client_range
from sensitivity.timing import spread

FAMILY = "flood"

#: A port carrying no application protocol the parser recognises, so the UDP
#: cases are scored by the UDP flood detector alone.
OPAQUE_UDP_PORT = 9999


def syn_burst(count: int, seconds: float, dst_port: int = 80) -> list[Any]:
    """Many distinct sources opening one connection each to one destination."""
    clients = client_range(count)
    return spread(
        [
            Ether()
            / IP(src=client, dst=EDGE_SERVER)
            / TCP(sport=EPHEMERAL_BASE + index, dport=dst_port, flags="S")
            for index, client in enumerate(clients)
        ],
        seconds,
    )


def udp_burst(src: str, count: int, seconds: float) -> list[Any]:
    """One source pushing datagrams at one destination."""
    return spread(
        [
            Ether()
            / IP(src=src, dst=EDGE_SERVER)
            / UDP(sport=EPHEMERAL_BASE + index, dport=OPAQUE_UDP_PORT)
            for index in range(count)
        ],
        seconds,
    )


def icmp_burst(src: str, count: int, seconds: float) -> list[Any]:
    """Echo requests from one source to one destination."""
    return spread(
        [Ether() / IP(src=src, dst=EDGE_SERVER) / ICMP() for _ in range(count)],
        seconds,
    )
