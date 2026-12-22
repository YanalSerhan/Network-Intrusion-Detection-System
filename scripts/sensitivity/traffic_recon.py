"""
How port fanout is built.

Data Setup:  Nothing.
Data Input:  A source, a port list, TCP flags and a duration.
Data Output: Stamped packets.

One builder serves the scans and the infrastructure that looks like them,
because breadth over destination ports is the measurement and both produce it
the same way. What differs is the source, the port list and the flags, which
is exactly what the cases vary.
"""

from typing import Any

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

from sensitivity.hosts import EDGE_SERVER
from sensitivity.timing import spread

FAMILY = "recon"
BOTH_SCANS = {"TcpPortScanDetector", "SynScanDetector"}

#: Ports a load balancer or monitoring agent would legitimately probe.
SERVICE_PORTS = [22, 25, 53, 80, 110, 143, 443, 587, 993, 3306, 5432, 6379, 8080, 8443]

#: Container ports an orchestrator probes: adjacent and high, which is the
#: shape a scan filter keying on port ranges would misread.
CONTAINER_PORTS = [8080, 8081, 8443, 9090, 9100, 9200, 9300, 9411]

#: Every mail submission port, tried in turn when the first refuses.
MAIL_PORTS = [25, 110, 143, 465, 587, 993, 2525]

#: What a network printer genuinely speaks: web, IPP, raw print, LPD, SNMP
#: and mDNS. Benign breadth with no infrastructure role to excuse it.
PRINTER_PORTS = [80, 161, 443, 515, 631, 5353, 9100, 9101, 9102]


def fanout(src: str, ports: list[int], flags: str, seconds: float) -> list[Any]:
    """
    One source touching a list of destination ports on one host.

    Args:
        src:     Source address.
        ports:   Destination ports, one packet each.
        flags:   TCP flag string — "S" for a half-open probe, "A" for an ACK scan.
        seconds: Span the burst occupies.

    Returns:
        Stamped packets.
    """
    return spread(
        [
            Ether() / IP(src=src, dst=EDGE_SERVER) / TCP(dport=port, flags=flags)
            for port in ports
        ],
        seconds,
    )
