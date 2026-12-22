"""
ARP cases: a poisoner keeping its mapping cached, and honest ARP chatter.

Data Setup:  Nothing.
Data Input:  None.
Data Output: Labelled cases for the ARP spoofing detector.

The detector counts ARP packets per claimed source rather than tracking which
MAC owns which address, which its own docstring is explicit about: it sees the
flood of gratuitous replies a poisoner sends, and misses one well-timed reply.
That makes its threshold unusually delicate — the honest ARP a host emits
after a lease renewal is only a few packets below the attack, so the two cases
here sit either side of a very narrow gap.
"""

from typing import Any

from scapy.layers.l2 import ARP, Ether

from sensitivity.case import Case, attack, benign
from sensitivity.hosts import BACKUP_SERVER, EDGE_SERVER, LOAD_BALANCER, WORKSTATION
from sensitivity.timing import spread

FAMILY = "arp"

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
SPOOFED_MAC = "de:ad:be:ef:00:01"
GATEWAY_IP = "192.168.1.1"


def _announcements(src_ip: str, src_mac: str, count: int, seconds: float) -> list[Any]:
    """Gratuitous ARP replies announcing ownership of an address."""
    return spread(
        [
            Ether(dst=BROADCAST_MAC)
            / ARP(op=2, psrc=src_ip, pdst=EDGE_SERVER, hwsrc=src_mac, hwdst=BROADCAST_MAC)
            for _ in range(count)
        ],
        seconds,
    )


def cases() -> list[Case]:
    """Return every ARP case, positive and negative."""
    return [
        attack(
            "arp_spoof_light_6",
            {"ArpSpoofingDetector"},
            lambda: _announcements(GATEWAY_IP, SPOOFED_MAC, 6, 20.0),
            "Six gratuitous replies claiming the gateway — enough to keep a "
            "poisoned mapping cached, and barely over the threshold.",
            FAMILY,
        ),
        attack(
            "arp_spoof_heavy_30",
            {"ArpSpoofingDetector"},
            lambda: _announcements(GATEWAY_IP, SPOOFED_MAC, 30, 10.0),
            "A poisoner refreshing its claim aggressively.",
            FAMILY,
        ),
        benign(
            "arp_housekeeping_9",
            lambda: _announcements(WORKSTATION, "02:00:00:00:00:09", 9, 30.0),
            "Duplicate-address detection and gateway resolution after a lease "
            "renewal: nine ARP packets from one host, nothing poisoned.",
            FAMILY,
        ),
            attack(
            "arp_spoof_sustained_60",
            {"ArpSpoofingDetector"},
            lambda: _announcements(GATEWAY_IP, SPOOFED_MAC, 60, 55.0),
            "A poisoner refreshing its claim on the gateway once a second so "
            "the real reply never wins the race. The ceiling case.",
            FAMILY,
        ),
        attack(
            "arp_spoof_burst_12",
            {"ArpSpoofingDetector"},
            lambda: _announcements(GATEWAY_IP, SPOOFED_MAC, 12, 20.0),
            "A dozen announcements in twenty seconds, between the light and "
            "heavy cases.",
            FAMILY,
        ),
        benign(
            "ha_failover_vip_4",
            lambda: _announcements(GATEWAY_IP, "02:00:5e:00:01:01", 4, 3.0),
            "A high-availability pair moving a virtual address: the new "
            "holder announces the same IP from a different MAC, which is "
            "exactly what a poisoner does. Four announcements, just under "
            "the shipped threshold — this is the case that sets it.",
            FAMILY,
        ),
        benign(
            "vm_migration_arp_7",
            lambda: _announcements(BACKUP_SERVER, "02:00:5e:00:02:07", 7, 8.0),
            "A live migration announcing the guest's address from its new "
            "host. Over the shipped threshold, and entirely routine in a "
            "virtualised estate.",
            FAMILY,
        ),
        benign(
            "dhcp_renew_announce_3",
            lambda: _announcements(WORKSTATION, "02:00:5e:00:03:03", 3, 2.0),
            "A client announcing itself after a lease renewal: a control, "
            "below every swept threshold.",
            FAMILY,
        ),
        benign(
            "lb_vip_healthcheck_arp_5",
            lambda: _announcements(LOAD_BALANCER, "02:00:5e:00:04:05", 5, 30.0),
            "A load balancer reasserting its virtual address on a timer. "
            "Sits exactly on the shipped threshold, so it decides whether "
            "the boundary is inclusive.",
            FAMILY,
        ),
    ]
