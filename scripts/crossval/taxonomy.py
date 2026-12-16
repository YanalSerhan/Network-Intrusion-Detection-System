"""
The shared vocabulary the two engines are compared in.

Network Defender names its findings after detector classes; Suricata names
them after signature IDs. Neither vocabulary is the other's, so both are
mapped onto one small set of attack categories, and the comparison is made in
that set. Keeping the maps here, as data, is what lets the report logic stay a
pure function of two category sets.
"""

from enum import StrEnum


class AttackCategory(StrEnum):
    """One attack behaviour, as either engine might report it."""

    PORT_SCAN = "port_scan"
    SYN_FLOOD = "syn_flood"
    UDP_FLOOD = "udp_flood"
    ICMP_FLOOD = "icmp_flood"
    SSH_BRUTE_FORCE = "ssh_brute_force"
    HTTP_BRUTE_FORCE = "http_brute_force"
    SUSPICIOUS_PORT = "suspicious_port"
    ARP_SPOOFING = "arp_spoofing"
    DNS_TUNNELING = "dns_tunneling"
    BEACONING = "beaconing"
    DATA_EXFILTRATION = "data_exfiltration"
    LATERAL_MOVEMENT = "lateral_movement"


#: Capture file stem -> the category it is built to contain. ``None`` is the
#: benign capture, which must leave both engines silent. These are the labels
#: the comparison scores against, and they mirror the end-to-end suite's own
#: expectations in tests/e2e/test_attack_scenarios.py.
GROUND_TRUTH: dict[str, AttackCategory | None] = {
    "tcp_port_scan": AttackCategory.PORT_SCAN,
    "syn_flood": AttackCategory.SYN_FLOOD,
    "udp_flood": AttackCategory.UDP_FLOOD,
    "icmp_flood": AttackCategory.ICMP_FLOOD,
    "ssh_brute_force": AttackCategory.SSH_BRUTE_FORCE,
    "http_brute_force": AttackCategory.HTTP_BRUTE_FORCE,
    "suspicious_port": AttackCategory.SUSPICIOUS_PORT,
    "arp_spoofing": AttackCategory.ARP_SPOOFING,
    "dns_tunneling": AttackCategory.DNS_TUNNELING,
    "beaconing": AttackCategory.BEACONING,
    "data_exfiltration": AttackCategory.DATA_EXFILTRATION,
    "lateral_movement": AttackCategory.LATERAL_MOVEMENT,
    "benign": None,
}

#: Network Defender detector class name -> category. Two scan detectors map to
#: one category on purpose: a half-open scan is still a port scan, and the
#: comparison is about the behaviour, not which detector caught it.
DETECTOR_CATEGORY: dict[str, AttackCategory] = {
    "TcpPortScanDetector": AttackCategory.PORT_SCAN,
    "SynScanDetector": AttackCategory.PORT_SCAN,
    "SynFloodDetector": AttackCategory.SYN_FLOOD,
    "UdpFloodDetector": AttackCategory.UDP_FLOOD,
    "IcmpFloodDetector": AttackCategory.ICMP_FLOOD,
    "SshBruteForceDetector": AttackCategory.SSH_BRUTE_FORCE,
    "HttpBruteForceDetector": AttackCategory.HTTP_BRUTE_FORCE,
    "SuspiciousPortDetector": AttackCategory.SUSPICIOUS_PORT,
    "ArpSpoofingDetector": AttackCategory.ARP_SPOOFING,
    "DnsTunnelingDetector": AttackCategory.DNS_TUNNELING,
    "BeaconingDetector": AttackCategory.BEACONING,
    "DataExfiltrationDetector": AttackCategory.DATA_EXFILTRATION,
    "LateralMovementDetector": AttackCategory.LATERAL_MOVEMENT,
}

#: Suricata signature ID -> category, for the rules in
#: config/suricata/network-defender.rules. The SID range 1000001+ is the
#: local-rule range; each rule carries the category in its message too, but the
#: comparison keys on the stable SID rather than parsing a human string.
SURICATA_SID_CATEGORY: dict[int, AttackCategory] = {
    1000001: AttackCategory.PORT_SCAN,
    1000002: AttackCategory.SYN_FLOOD,
    1000003: AttackCategory.UDP_FLOOD,
    1000004: AttackCategory.ICMP_FLOOD,
    1000005: AttackCategory.SSH_BRUTE_FORCE,
    1000006: AttackCategory.HTTP_BRUTE_FORCE,
    1000007: AttackCategory.SUSPICIOUS_PORT,
}

#: Categories with no Suricata rule, and why none can be written. These are not
#: omissions: each needs state a per-packet signature does not keep, so the
#: signature model cannot express the detection at any threshold. Suricata's
#: silence on these captures is the finding, not a gap in the ruleset.
STRUCTURAL_GAPS: dict[AttackCategory, str] = {
    AttackCategory.ARP_SPOOFING: (
        "Suricata does not decode ARP, and gratuitous-ARP volume is an "
        "address-table property, not a packet-content match."
    ),
    AttackCategory.DNS_TUNNELING: (
        "Detection is the Shannon entropy of query names over a window; a "
        "signature matches bytes and cannot compute a distribution."
    ),
    AttackCategory.BEACONING: (
        "The signal is the regularity of inter-connection intervals; a "
        "stateless rule sees one packet and cannot measure periodicity."
    ),
    AttackCategory.DATA_EXFILTRATION: (
        "The signal is bytes sent out of the network over a window; summing a "
        "flow's volume is flow accounting, not a per-packet match."
    ),
    AttackCategory.LATERAL_MOVEMENT: (
        "The signal is the count of distinct internal peers one host touches; "
        "a threshold counts packets, not distinct destinations."
    ),
}
