"""
DNS cases: tunnelled payload.

Data Setup:  Nothing.
Data Input:  None.
Data Output: Positive cases for the DNS tunnelling detector.

The detector requires volume *and* a majority of high-entropy names. Both
halves are exercised: the quiet tunnel sits under the shipped query threshold
and the hex-encoded one keeps its volume while dropping its entropy, because
sixteen symbols cap Shannon entropy at four bits a character and the threshold
asks for four and a half. That case is a real evasion, and it is in the corpus
as a positive precisely so the recall figure pays for it.
"""

from sensitivity.benign_dns import cases as benign_cases
from sensitivity.case import Case, attack
from sensitivity.hosts import COMPROMISED_HOST
from sensitivity.traffic_dns import (
    ENCODED_ALPHABET,
    FAMILY,
    HEX_ALPHABET,
    TUNNEL_LABEL_LENGTH,
    encoded,
    queries,
)


def cases() -> list[Case]:
    """Return every DNS case, positive and negative."""
    return attacks() + benign_cases()


def attacks() -> list[Case]:
    """Return every dns case a detector should fire on."""
    return [
        attack(
            "dns_tunnel_30q",
            {"DnsTunnelingDetector"},
            lambda: queries(
                COMPROMISED_HOST,
                encoded(30, TUNNEL_LABEL_LENGTH, ENCODED_ALPHABET, ".tunnel.example"),
                60.0,
            ),
            "A tunnel kept quiet: thirty queries a minute, under the shipped "
            "threshold of fifty.",
            FAMILY,
        ),
        attack(
            "dns_tunnel_120q",
            {"DnsTunnelingDetector"},
            lambda: queries(
                COMPROMISED_HOST,
                encoded(120, TUNNEL_LABEL_LENGTH, ENCODED_ALPHABET, ".tunnel.example"),
                60.0,
            ),
            "A tunnel moving real data, at two queries a second.",
            FAMILY,
        ),
        attack(
            "dns_tunnel_60q",
            {"DnsTunnelingDetector"},
            lambda: queries(
                COMPROMISED_HOST,
                encoded(60, TUNNEL_LABEL_LENGTH, ENCODED_ALPHABET, ".tunnel.example"),
                60.0,
            ),
            "Sixty encoded queries a minute — just over the shipped "
            "threshold, where the quiet tunnel sits just under it.",
            FAMILY,
        ),
        attack(
            "dns_tunnel_200q",
            {"DnsTunnelingDetector"},
            lambda: queries(
                COMPROMISED_HOST,
                encoded(200, TUNNEL_LABEL_LENGTH, ENCODED_ALPHABET, ".tunnel.example"),
                55.0,
            ),
            "A tunnel moving data as fast as DNS allows: the ceiling case.",
            FAMILY,
        ),
        attack(
            "dns_tunnel_hex_80q",
            {"DnsTunnelingDetector"},
            lambda: queries(
                COMPROMISED_HOST,
                encoded(80, TUNNEL_LABEL_LENGTH, HEX_ALPHABET, ".tunnel.example"),
                50.0,
            ),
            "Hex-encoded payload rather than base36. Fewer symbols means "
            "lower entropy per character, so this is the case that shows "
            "whether the entropy threshold is carrying the decision or the "
            "query count is.",
            FAMILY,
        ),
    ]
