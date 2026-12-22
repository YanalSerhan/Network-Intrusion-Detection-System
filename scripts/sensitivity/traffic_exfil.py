"""
How bulk transfers and internal fanout are built.

Data Setup:  Nothing.
Data Input:  A source, a destination or peer list, and a duration.
Data Output: Stamped packets.

Byte volume is built from offload-sized segments rather than many small
packets, so a case's packet count stays manageable at a hundred megabytes.
The fan-out builder is shared between the lateral-movement cases and the
infrastructure that legitimately reaches every host, for the usual reason:
the difference has to be in the traffic, not in how it was made.
"""

from typing import Any

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

from sensitivity.hosts import EPHEMERAL_BASE
from sensitivity.timing import spread

FAMILY = "exfiltration"

#: A generic segmentation-offload segment, just under the 65 535-octet ceiling
#: the IP total-length field imposes.
SEGMENT_BYTES = 60_000
MEGABYTE = 1_000_000

HTTPS_PORT = 443
SMB_PORT = 445
SNMP_PORT = 161


def bulk_transfer(src: str, dst: str, megabytes: int, seconds: float) -> list[Any]:
    """One source pushing a volume of data to one destination."""
    payload = b"\x00" * SEGMENT_BYTES
    count = (megabytes * MEGABYTE) // SEGMENT_BYTES
    return spread(
        [
            Ether()
            / IP(src=src, dst=dst)
            / TCP(sport=EPHEMERAL_BASE, dport=HTTPS_PORT, flags="PA")
            / payload
            for _ in range(count)
        ],
        seconds,
    )


def fan_out(src: str, targets: list[str], port: int, udp: bool, seconds: float) -> list[Any]:
    """One source reaching many internal peers on one service port."""
    transport = UDP(dport=port) if udp else TCP(dport=port, flags="S")
    return spread(
        [Ether() / IP(src=src, dst=target) / transport for target in targets],
        seconds,
    )
