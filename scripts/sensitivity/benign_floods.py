"""
The busy hosts that look like the victim of a flood.

Data Setup:  Nothing.
Data Input:  None.
Data Output: Negative cases for the three flood detectors.

These set the floor under each threshold. Three hundred real clients on a web
server are identical to a distributed SYN flood per destination; a game client
at two hundred datagrams a second out-rates a light UDP flood; a monitoring
sweep sits a handful of packets under the ICMP threshold. None can be
separated from an attack by volume, which is what makes them worth measuring
against.
"""

from sensitivity.case import Case, benign
from sensitivity.hosts import AUTOMATION_HOST, BACKUP_SERVER, MONITOR, NAT_GATEWAY, WORKSTATION
from sensitivity.traffic_floods import FAMILY, icmp_burst, syn_burst, udp_burst


def cases() -> list[Case]:
    """Return every benign floods case."""
    return [
        benign(
            "busy_web_server_300",
            lambda: syn_burst(300, 10.0, dst_port=443),
            "Three hundred real clients connecting to one web server. Per "
            "destination this is identical to a distributed SYN flood, and it "
            "is what sets the floor under the SYN threshold.",
            FAMILY,
        ),
        benign(
            "voip_stream_400",
            lambda: udp_burst(WORKSTATION, 400, 10.0),
            "An RTP media stream: sustained single-source UDP, at a rate no "
            "control-plane protocol reaches.",
            FAMILY,
        ),
        benign(
            "availability_ping_90",
            lambda: icmp_burst(MONITOR, 90, 90.0),
            "A monitoring host pinging a server once a second. Low rate, high "
            "total — so a long window sees a flood where a short one does not.",
            FAMILY,
        ),
        benign(
            "traceroute_burst_30",
            lambda: icmp_burst(WORKSTATION, 30, 3.0),
            "A traceroute: a short, sharp ICMP burst with a benign cause.",
            FAMILY,
        ),
        benign(
            "dns_resolver_busy_130",
            lambda: udp_burst(NAT_GATEWAY, 130, 1.0),
            "A recursive resolver behind NAT answering a burst of clients. "
            "Single source, 130 datagrams in a second — above the shipped "
            "UDP threshold, so this is the case that sets its floor.",
            FAMILY,
        ),
        benign(
            "game_server_udp_200",
            lambda: udp_burst(WORKSTATION, 200, 1.0),
            "A real-time game client at 200 datagrams a second. The highest "
            "honest single-source UDP rate in the corpus, and the reason the "
            "UDP threshold cannot simply be lowered to catch the light flood.",
            FAMILY,
        ),
        benign(
            "ntp_pool_sync_60",
            lambda: udp_burst(AUTOMATION_HOST, 60, 4.0),
            "A host synchronising against a pool: a brief, modest UDP burst "
            "with an obvious cause.",
            FAMILY,
        ),
        benign(
            "cdn_edge_syn_35",
            lambda: syn_burst(35, 1.0, dst_port=443),
            "Thirty-five clients reaching a CDN edge in one second — just "
            "under the shipped SYN threshold. Paired with the light flood at "
            "55, this is where the decision actually lives.",
            FAMILY,
        ),
        benign(
            "icmp_monitoring_sweep_15",
            lambda: icmp_burst(MONITOR, 15, 1.0),
            "A monitoring host checking fifteen targets in a second. Under "
            "the shipped ICMP threshold and over the lowest swept one.",
            FAMILY,
        ),
        benign(
            "pmtu_discovery_12",
            lambda: icmp_burst(BACKUP_SERVER, 12, 2.0),
            "Path-MTU discovery during a large transfer: fragmentation-needed "
            "replies, which are ICMP and are the transfer working correctly.",
            FAMILY,
        ),
    ]
