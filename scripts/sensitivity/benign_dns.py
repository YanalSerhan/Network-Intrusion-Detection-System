"""
The encoded lookups that resemble a tunnel.

Data Setup:  Nothing.
Data Input:  None.
Data Output: Negative cases for the DNS tunnelling detector.

Volume alone flags a busy resolver and entropy alone flags the random
subdomains a CDN generates, so there is a negative case for each claim: a
resolver carrying three hundred ordinary lookups, a CDN issuing base32 cache
keys, and a mail server fetching hex DKIM selectors that look encoded because
they are — just not by an attacker.
"""

from sensitivity.case import Case, benign
from sensitivity.hosts import MONITOR, WORKSTATION
from sensitivity.traffic_dns import (
    CDN_LABEL_LENGTH,
    ENCODED_ALPHABET,
    FAMILY,
    HEX_ALPHABET,
    ORDINARY_NAMES,
    TUNNEL_LABEL_LENGTH,
    encoded,
    queries,
)


def cases() -> list[Case]:
    """Return every benign dns case."""
    return [
        benign(
            "cdn_cache_keys_60q",
            lambda: queries(
                WORKSTATION,
                encoded(60, CDN_LABEL_LENGTH, HEX_ALPHABET, ".cdn.example"),
                60.0,
            ),
            "Machine-generated CDN hostnames: random, but hexadecimal and "
            "short, so the entropy per character stays under the threshold.",
            FAMILY,
        ),
        benign(
            "reputation_lookups_80q",
            lambda: queries(
                WORKSTATION,
                encoded(80, TUNNEL_LABEL_LENGTH, ENCODED_ALPHABET, ".rep.example"),
                60.0,
            ),
            "An endpoint agent doing encoded reputation lookups. Byte for "
            "byte the same shape as the tunnel above — the hardest negative "
            "in the corpus, and one the detector has no way to pass.",
            FAMILY,
        ),
        benign(
            "resolver_busy_300q",
            lambda: queries(WORKSTATION, ORDINARY_NAMES * 60, 20.0),
            "Three hundred ordinary lookups in twenty seconds: well over "
            "every query-count threshold, and saved only by the entropy test.",
            FAMILY,
        ),
        benign(
            "dkim_key_lookups_40q",
            lambda: queries(
                WORKSTATION,
                encoded(40, CDN_LABEL_LENGTH, HEX_ALPHABET, "._domainkey.example.com"),
                45.0,
            ),
            "A mail server fetching DKIM public keys. The leading label is a "
            "hex selector, which is machine-generated and looks encoded "
            "because it is — just not by an attacker.",
            FAMILY,
        ),
        benign(
            "spf_resolution_55q",
            lambda: queries(WORKSTATION, ORDINARY_NAMES * 11, 50.0),
            "SPF evaluation walking include chains: fifty-five queries a "
            "minute, over the shipped count threshold, with nothing unusual "
            "in any single name. Count alone would raise this.",
            FAMILY,
        ),
        benign(
            "reputation_feed_150q",
            lambda: queries(MONITOR, ORDINARY_NAMES * 30, 55.0),
            "A reputation agent checking a block list: a hundred and fifty "
            "ordinary names a minute. The highest honest query rate here "
            "after the resolver, and the reason entropy has to participate.",
            FAMILY,
        ),
    ]
