"""
How repeated authentication attempts are built.

Data Setup:  Nothing.
Data Input:  A source, targets or a path, and a duration.
Data Output: Stamped packets.

Shared between the brute-force cases and the automation that authenticates
honestly, because both detectors key on the source and the traffic is
otherwise the same: a connection per host, or a POST per attempt.
"""

from typing import Any

from scapy.layers.http import HTTP, HTTPRequest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

from sensitivity.hosts import EDGE_SERVER, EPHEMERAL_BASE
from sensitivity.timing import spread

FAMILY = "credentials"

SSH_PORT = 22
HTTP_PORT = 80


def ssh_attempts(src: str, targets: list[str], seconds: float) -> list[Any]:
    """One source opening an SSH connection to each target in turn."""
    return spread(
        [
            Ether()
            / IP(src=src, dst=target)
            / TCP(sport=EPHEMERAL_BASE + index, dport=SSH_PORT, flags="S")
            for index, target in enumerate(targets)
        ],
        seconds,
    )


def auth_requests(src: str, path: bytes, count: int, seconds: float) -> list[Any]:
    """One source POSTing to an authentication endpoint repeatedly."""
    return spread(
        [
            Ether()
            / IP(src=src, dst=EDGE_SERVER)
            / TCP(sport=EPHEMERAL_BASE + index, dport=HTTP_PORT, flags="PA")
            / HTTP()
            / HTTPRequest(Method=b"POST", Path=path, Host=b"portal.example")
            for index in range(count)
        ],
        seconds,
    )
