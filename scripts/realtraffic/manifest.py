"""
What real capture to fetch, how to verify it, and how to cut it into slices.

Data only: the source file and its checksum, the slices to carve from it, and
the dataset citation. The pipeline reads this; keeping it declarative means the
exact windows and filters are reviewable here rather than buried in shell.
"""

from dataclasses import dataclass

from crossval.taxonomy import AttackCategory


@dataclass(frozen=True)
class RealSource:
    """The capture file to fetch and the checksum that proves it."""

    repo_id: str
    repo_type: str
    filename: str
    sha256: str
    first_packet_utc: str
    note: str


#: CIC-IDS2017, Friday. Mirrored on the Hugging Face Hub; the checksum is this
#: exact file, so a re-mirror that changed the bytes would fail verification
#: rather than silently evaluate against different traffic.
SOURCE = RealSource(
    repo_id="bencorn/CICIDS2017",
    repo_type="dataset",
    filename="pcaps/Friday-WorkingHours.pcap",
    sha256="beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0",
    first_packet_utc="2017-07-07 11:59:39",
    note="~8.8 GB, 9.997M packets, 2017-07-07 11:59-20:02 UTC.",
)


@dataclass(frozen=True)
class RealSlice:
    """
    One window carved from the source, and what should be found in it.

    Attributes:
        name:    Output stem, also the row key in the results.
        label:   The dataset's own label for this traffic.
        expected: The category the detectors should report, or ``None`` for
            the benign baseline. DDoS maps to ``SYN_FLOOD`` because that is the
            nearest category this system has; the write-up says so plainly.
        bpf:     A tcpdump filter applied to the full capture first, or ``""``
            to take every host.
        start_utc, end_utc: A UTC time window to trim to, or ``""`` for the
            whole duration. Times are the capture's own (UTC); the pipeline
            forces TZ=UTC so a slice does not depend on the machine's zone.
    """

    name: str
    label: str
    expected: AttackCategory | None
    bpf: str
    start_utc: str
    end_utc: str


#: Attacker addresses on the CIC Friday testbed. The external Kali host is the
#: botnet C2 at 205.174.165.73; its scan and DDoS reach the victim network
#: through the firewall's NAT and appear as 172.16.0.1, which is why the two
#: volumetric slices filter on that address rather than on the Kali host.
_NAT_ATTACKER = "host 172.16.0.1"
_BOTNET = "host 205.174.165.73 or host 205.174.165.69 or host 205.174.165.70 or host 205.174.165.71"

SLICES: tuple[RealSlice, ...] = (
    RealSlice(
        name="real_benign",
        label="Benign (pre-attack baseline)",
        expected=None,
        bpf="",
        start_utc="2017-07-07 12:00:00",
        end_utc="2017-07-07 12:01:00",
    ),
    RealSlice(
        name="real_port_scan",
        label="Port scan (nmap, via NAT)",
        expected=AttackCategory.PORT_SCAN,
        bpf=_NAT_ATTACKER,
        start_utc="2017-07-07 17:55:00",
        end_utc="2017-07-07 17:56:00",
    ),
    RealSlice(
        name="real_ddos",
        label="DDoS LOIT (to victim :80)",
        expected=AttackCategory.SYN_FLOOD,
        bpf=_NAT_ATTACKER,
        start_utc="2017-07-07 18:58:00",
        end_utc="2017-07-07 18:59:00",
    ),
    RealSlice(
        name="real_botnet",
        label="Botnet ARES C2",
        expected=AttackCategory.BEACONING,
        bpf=_BOTNET,
        start_utc="",
        end_utc="",
    ),
)

#: Required attribution for the dataset. Printed by the pipeline and reproduced
#: in docs/REAL_TRAFFIC_EVALUATION.md.
CITATION = (
    "Iman Sharafaldin, Arash Habibi Lashkari, Ali A. Ghorbani, "
    '"Toward Generating a New Intrusion Detection Dataset and Intrusion '
    'Traffic Characterization", ICISSP 2018. CIC-IDS2017, '
    "Canadian Institute for Cybersecurity, University of New Brunswick."
)
