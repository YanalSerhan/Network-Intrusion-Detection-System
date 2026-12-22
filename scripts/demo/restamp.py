"""
Moving a corpus case onto a different host.

Data Setup:  Nothing.
Data Input:  Built packets and a replica index.
Data Output: The same traffic, from a different source.

A detector keys on an address, so changing the address is enough to make the
replay a separate finding rather than a duplicate of one already in the
database. Nothing else about the traffic changes: the packet count, the
timing and the ports are whatever the corpus case built, because those are
what the case was labelled for.

Only the addresses the case actually used are rewritten, and each distinct
address maps to a distinct new one. A case contacting several internal peers
— lateral movement, SSH spraying — must keep *which* peers it contacted
distinct, or the fan-out it is labelled for collapses to one peer and the
detector stops firing. A flood has the same requirement on its sources.

Each address also keeps its side of the perimeter; `demo.hosts` explains why,
and what broke when the first version of this module did not.
"""

from typing import Any

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP

from demo.hosts import peer_for, source_for


def _is_internal(address: str) -> bool:
    """Return True for an address inside the monitored segment."""
    return address.startswith(("192.168.", "10.", "172.16."))


def _mapping(addresses: list[str], index: int) -> dict[str, str]:
    """
    Build an address rewrite for one replica.

    The first source seen becomes the replica's source; every other address
    keeps its position relative to it, so a fan-out stays a fan-out.

    Args:
        addresses: Distinct addresses in the case, in first-seen order.
        index:     Which capture of the run this is.

    Returns:
        Old address -> new address.
    """
    if not addresses:
        return {}
    origin = addresses[0]
    mapping = {origin: source_for(index, _is_internal(origin))}
    placed = {True: 0, False: 0}
    for address in addresses[1:]:
        internal = _is_internal(address)
        mapping[address] = peer_for(index, placed[internal], internal)
        placed[internal] += 1
    return mapping


#: Where an address lives in a packet: the layer, and the fields on it.
_ADDRESS_FIELDS = ((IP, ("src", "dst")), (ARP, ("psrc", "pdst")))


def _addresses(packets: list[Any]) -> list[str]:
    """
    Return every distinct address in the capture, in first-seen order.

    Args:
        packets: Packets as the case built them.

    Returns:
        Addresses, first-seen first, so the source leads.
    """
    seen: list[str] = []
    for packet in packets:
        for layer, fields in _ADDRESS_FIELDS:
            if layer not in packet:
                continue
            for field in fields:
                value = getattr(packet[layer], field)
                if value not in seen:
                    seen.append(value)
    return seen


def _rewrite(packet: Any, mapping: dict[str, str]) -> None:
    """
    Apply an address mapping to one packet, in place.

    Args:
        packet:  The packet to rewrite.
        mapping: Old address -> new address.
    """
    for layer, fields in _ADDRESS_FIELDS:
        if layer not in packet:
            continue
        for field in fields:
            current = getattr(packet[layer], field)
            if current in mapping:
                setattr(packet[layer], field, mapping[current])


def restamp(packets: list[Any], index: int) -> list[Any]:
    """
    Rewrite a case's addresses for one capture of the run, in place.

    Args:
        packets: Packets as the case built them.
        index:   Which capture of the run this is. Index 0 is left untouched,
                 so the first capture is the corpus case exactly.

    Returns:
        The same packet objects.
    """
    if index == 0:
        return packets
    mapping = _mapping(_addresses(packets), index)
    for packet in packets:
        _rewrite(packet, mapping)
        _clear_checksums(packet)
    return packets


def _clear_checksums(packet: Any) -> None:
    """
    Drop cached checksums so Scapy recomputes them for the new addresses.

    An IP checksum covers the addresses, and the TCP and UDP checksums cover
    a pseudo-header that includes them. Left in place, the rewritten packet
    carries the original's checksums and a strict reader rejects it.

    Args:
        packet: The packet to clear, modified in place.
    """
    for layer in (IP, TCP, UDP):
        if layer in packet and getattr(packet[layer], "chksum", None) is not None:
            del packet[layer].chksum
