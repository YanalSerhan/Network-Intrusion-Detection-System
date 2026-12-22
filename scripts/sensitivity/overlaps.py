"""
Detectors a threshold cannot fix, and what would fix them.

Data Setup:  Nothing.
Data Input:  None.
Data Output: One recorded finding per detector.

A detector is listed here when its benign and malicious ranges *overlap at its
own window*: the loudest benign case fires at a threshold at or above the one
the quietest attack needs, so every threshold either misses an attack or
reports a legitimate host. That is a property of the signal the detector reads,
not of the number it reads it against, so the entry names the signal that
would separate them — a change to the detector rather than to its
configuration.

Recorded so a future tuning pass does not rediscover them by fitting a
threshold to one benign case's volume, which is what the first draft of
`DETECTION_TUNING.md` did.

**This list grew from five to nine when the corpus grew from 49 cases to 110.**
Nothing about the detectors changed. The new benign cases were deliberately
sized to land inside the range the attacks occupy — a game client out-rating a
light UDP flood, a deployment run reaching more hosts than a contained lateral
sweep, a metrics agent as regular as any beacon — and four more detectors
turned out to have no clean threshold once traffic like that was in the
corpus. A corpus whose benign cases all score zero cannot show a threshold
costing anything, and the first one largely did.

Three detectors are *not* here, and the distinction is worth keeping precise:
`IcmpFloodDetector`, `SynScanDetector` and `TcpPortScanDetector` have a gap
between their loudest benign case and their quietest *firing* attack. Only
`IcmpFloodDetector` reaches full recall with no false positives anywhere on
the grid; for the two scan detectors the attacks they miss are missed because
the window is too short to hold a slow scan, which is a window problem rather
than a threshold one.
"""

#: Detector -> the overlap, and the signal that would separate it. Figures are
#: the highest threshold at which each case still fires, at the detector's
#: configured window, from `research/case_outcomes.csv`.
UNSEPARABLE_BY_THRESHOLD: dict[str, str] = {
    "ArpSpoofingDetector": (
        "Duplicate-address detection after a lease renewal fires up to 8 and "
        "a light poisoner only up to 6, and a live migration announcing a "
        "guest is indistinguishable from either. The shipped threshold of 5 "
        "alerts on both and is kept: ARP poisoning is worth a false positive "
        "that one MAC allowlist entry removes, and raising it to clear the "
        "overlap would lose the quiet half of the attack. What would separate "
        "them is MAC-to-IP mapping surveillance, which the detector's own "
        "docstring names as the thing it simplified away."
    ),
    "BeaconingDetector": (
        "A metrics agent posting every thirty seconds fires up to 45; the "
        "slowest beacon only up to 12. Regularity is the whole signal and a "
        "great deal of legitimate software is regular, so no count separates "
        "them. Needs destination reputation or a known-good list."
    ),
    "DataExfiltrationDetector": (
        "Database replication to an off-site replica fires up to 70 MB; a "
        "staged archive only up to 30 MB. Narrower than it was — the "
        "detector now counts only bytes that leave the estate, which removed "
        "the internal nightly backup — but replication leaves the estate by "
        "design and ships eighty megabytes a minute every minute. "
        "`allowed_destinations` is the instrument, not a higher number."
    ),
    "DnsTunnelingDetector": (
        "Encoded reputation lookups fire up to 75 queries a minute; a quiet "
        "tunnel only up to 30. The detector takes a registered-domain "
        "allowlist, which closes this with one entry — but it ships empty, "
        "because the names worth trusting are a given site's own, so the "
        "overlap stands until an operator fills it in. Separately, a "
        "hex-encoded tunnel evades the entropy test entirely; see "
        "`docs/RESULTS.md`."
    ),
    "HttpBruteForceDetector": (
        "An SSO portal behind an office NAT gateway fires up to 15; a slow "
        "brute force only up to 5. Fifty people signing in from one address "
        "is the classic cause of this false positive in production, and no "
        "packet field distinguishes it from one attacker. Needs per-account "
        "failure counts, which means reading responses rather than requests."
    ),
    "LateralMovementDetector": (
        "A deployment run touching 26 hosts fires up to 25; a contained "
        "lateral sweep only up to 12. The shipped threshold of 20 misses the "
        "smaller sweep and still catches the patch agent. Closing it needs to "
        "know which hosts are supposed to fan out."
    ),
    "SshBruteForceDetector": (
        "A deployment run opening a session per host fires up to 20; a slow "
        "brute force only up to 5. Same shape as the HTTP case and the same "
        "cause: the detector keys on the source, and automation is a source "
        "that authenticates constantly."
    ),
    "SynFloodDetector": (
        "An aggressive port scan fires up to 20 at the one-second window, and "
        "so does a flood held at twenty connections a second — the scan is a "
        "negative sample here, however malicious it is. The two are "
        "separated by breadth over ports, which is the scan detectors' job, "
        "not by SYN volume."
    ),
    "UdpFloodDetector": (
        "A real-time game client fires up to 200 datagrams a second; a "
        "moderate flood only up to 75. The honest single-source UDP rate "
        "simply exceeds the attack's, so the threshold cannot be lowered to "
        "catch the light flood without taking the game client with it."
    ),
}
