"""
How DNS queries and encoded names are built.

Data Setup:  A seeded RNG, so every generated label is reproducible.
Data Input:  A source, a list of names and a duration.
Data Output: Stamped packets, and the names to put in them.

The name generator is shared on purpose. A tunnel's label and a CDN's cache
key are both machine-generated strings, and the only difference the detector
can see is their length and alphabet — so both are built by the same function
with different arguments, rather than by two functions that might differ in
some other way as well.
"""

import random
from typing import Any

from pcap_scenarios.common import RANDOM_SEED
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether

from sensitivity.hosts import EPHEMERAL_BASE, PUBLIC_RESOLVER
from sensitivity.timing import spread

FAMILY = "dns"

DNS_PORT = 53
ENCODED_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
HEX_ALPHABET = "0123456789abcdef"

#: Long enough that the entropy estimate is stable and that the fixed suffix
#: does not dilute it below the threshold, and inside the 63-octet label limit.
TUNNEL_LABEL_LENGTH = 55

#: A CDN's cache key is much shorter, which is most of why its entropy per
#: character comes out lower once the fixed suffix is included.
CDN_LABEL_LENGTH = 16

ORDINARY_NAMES = [
    "www.example.com",
    "api.example.com",
    "mail.example.org",
    "updates.example.net",
    "docs.example.com",
]


def queries(src: str, names: list[str], seconds: float) -> list[Any]:
    """One source resolving a list of names."""
    return spread(
        [
            Ether()
            / IP(src=src, dst=PUBLIC_RESOLVER)
            / UDP(sport=EPHEMERAL_BASE + index, dport=DNS_PORT)
            / DNS(rd=1, qd=DNSQR(qname=name, qtype=1))
            for index, name in enumerate(names)
        ],
        seconds,
    )


def encoded(count: int, length: int, alphabet: str, suffix: str) -> list[str]:
    """Generate `count` names whose leading label is encoded payload."""
    rng = random.Random(RANDOM_SEED)
    return [
        "".join(rng.choice(alphabet) for _ in range(length)) + suffix for _ in range(count)
    ]
