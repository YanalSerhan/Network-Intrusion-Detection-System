"""
The infrastructure whose traffic is shaped like a scan.

Data Setup:  Nothing.
Data Input:  None.
Data Output: Negative cases for the two breadth detectors.

Sized to land inside the range the scans occupy, because a corpus whose benign
cases all score zero cannot show a threshold costing anything. A monitoring
agent taking a service inventory is the widest honest fanout here and decides
how low the port-scan threshold can go; a load balancer, an orchestrator and
a printer fill in the range below it.
"""

from sensitivity.case import Case, benign
from sensitivity.hosts import AUTOMATION_HOST, LOAD_BALANCER, MONITOR, WORKSTATION
from sensitivity.traffic_recon import (
    CONTAINER_PORTS,
    FAMILY,
    MAIL_PORTS,
    PRINTER_PORTS,
    SERVICE_PORTS,
    fanout,
)


def cases() -> list[Case]:
    """Return every benign recon case."""
    return [
        benign(
            "lb_backend_probe_10ports",
            lambda: fanout(LOAD_BALANCER, SERVICE_PORTS[:10], "S", 30.0),
            "A load balancer health-checking ten services on one backend. "
            "Indistinguishable from a scan by breadth alone.",
            FAMILY,
        ),
        benign(
            "service_inventory_14ports",
            lambda: fanout(MONITOR, SERVICE_PORTS, "S", 90.0),
            "A monitoring agent taking a service inventory — the widest "
            "honest fanout in the corpus, and the case that decides how low "
            "the port-scan threshold can go.",
            FAMILY,
        ),
        benign(
            "browser_session_4ports",
            lambda: fanout(WORKSTATION, [80, 443, 8080, 8443], "S", 6.0),
            "A control: ordinary client behaviour, well below every threshold.",
            FAMILY,
        ),
        benign(
            "nagios_service_check_11ports",
            lambda: fanout(MONITOR, SERVICE_PORTS[:11], "S", 45.0),
            "A monitoring server checking eleven services. Sits just under "
            "the shipped port-scan threshold and above the SYN one, so it "
            "costs recall on exactly one detector.",
            FAMILY,
        ),
        benign(
            "k8s_readiness_probe_8ports",
            lambda: fanout(AUTOMATION_HOST, CONTAINER_PORTS, "S", 20.0),
            "An orchestrator probing eight container ports on one node. The "
            "ports are adjacent and high, which is the shape a scan filter "
            "keying on port ranges would misread.",
            FAMILY,
        ),
        benign(
            "mail_relay_multiport_7",
            lambda: fanout(AUTOMATION_HOST, MAIL_PORTS, "S", 40.0),
            "A relay trying every mail submission port in turn after the "
            "first refuses. Sequential failure and retry looks like a walk.",
            FAMILY,
        ),
        benign(
            "printer_discovery_9ports",
            lambda: fanout(WORKSTATION, PRINTER_PORTS, "S", 15.0),
            "A workstation discovering a network printer, which genuinely "
            "speaks nine protocols. Benign breadth with no infrastructure "
            "role to excuse it.",
            FAMILY,
        ),
    ]
