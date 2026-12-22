"""
The cast of hosts a seeded demonstration uses.

Data Setup:  Module-level constants only.
Data Input:  A capture index, and which address of the capture is being moved.
Data Output: Addresses to re-stamp a case onto.

Every address is from a range reserved for documentation (RFC 5737) or is
private, so a screenshot of the dashboard names no real third party. The
index picks deterministically rather than drawing at random, so seeding twice
produces the same console and a screenshot can be reproduced.

Two properties the seeding run depends on:

*Sources are distinct inside a batch.* A detector reports an episode once per
key and stays quiet until it ends, so two captures sharing a source inside one
evaluation produce one alert, not two. `POOL` is kept equal to the seeder's
batch size, so consecutive captures never share a source until the next
evaluation has drawn a line under the last.

*An address keeps its side of the perimeter.* An internal address is replaced
by an internal one and an external by an external. Exfiltration is bytes
leaving the segment and a flood is many outside hosts reaching one inside it;
move a destination across the perimeter and the traffic stops being the thing
the case was labelled for. The first attempt at this module did exactly that,
and every SYN-flood and exfiltration alert quietly disappeared from the
seeded database.
"""

#: Addresses per source pool. Kept equal to the seeder's batch size.
POOL = 24

#: External sources an inbound attack can come from.
EXTERNAL_SOURCES = [f"198.51.100.{10 + index * 7}" for index in range(POOL)]

#: Internal hosts an outbound or lateral attack can come from. Disjoint from
#: the peer ranges below, so a re-stamped case never has a host attacking
#: itself — which would make a fan-out one peer shorter than its label says.
INTERNAL_SOURCES = [f"192.168.1.{40 + index * 3}" for index in range(POOL)]

#: Final octets available to internal peers: the rest of the segment.
_INTERNAL_PEER_BASE = 150
_INTERNAL_PEER_SPAN = 100

#: Internal peers are spread by this per capture, so two captures in a batch
#: reaching the same number of peers still reach different ones.
_INTERNAL_STRIDE = 7

#: The same, for external peers in TEST-NET-3.
_EXTERNAL_STRIDE = 11
_EXTERNAL_SPAN = 254


def source_for(index: int, internal: bool) -> str:
    """
    Return the source address a capture should use.

    Args:
        index:    Which capture of the run this is.
        internal: True when the case was sourced from inside the segment, so
                  the replacement has to be internal too — moving a
                  lateral-movement case to an external source would make it a
                  different finding.

    Returns:
        An address.
    """
    pool = INTERNAL_SOURCES if internal else EXTERNAL_SOURCES
    return pool[index % len(pool)]


def peer_for(index: int, position: int, internal: bool) -> str:
    """
    Return the address standing in for one of a capture's other hosts.

    Distinct in `position`, so a case that reaches forty peers still reaches
    forty, and on the same side of the perimeter as the address it replaces.

    Args:
        index:    Which capture of the run this is.
        position: Which other address of this capture, counted per side.
        internal: True for an address inside the segment.

    Returns:
        An address.
    """
    if internal:
        octet = _INTERNAL_PEER_BASE + (index * _INTERNAL_STRIDE + position) % _INTERNAL_PEER_SPAN
        return f"192.168.1.{octet}"
    return f"203.0.113.{(index * _EXTERNAL_STRIDE + position) % _EXTERNAL_SPAN + 1}"
