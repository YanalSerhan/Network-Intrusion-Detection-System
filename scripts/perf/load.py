"""
The traffic the benchmark runs on.

Data Setup:  Nothing.
Data Input:  Every capture in `tests/data/pcaps/`.
Data Output: A parsed packet stream, and the capture list behind it.

The load is the committed corpus rather than one synthetic packet repeated,
for the reason the throughput suite gives: a single repeated packet lets every
detector's per-source state collapse to one entry, so the measurement stops
including the data structure that actually grows. Using the captures also
makes the figure reproducible by anyone who clones the repository, which is
the condition Milestone 29 puts on publishing it.
"""

from pathlib import Path
from typing import Any

from scapy.utils import rdpcap

#: Where the committed sample captures live, relative to the project root.
PCAP_DIR = Path("tests") / "data" / "pcaps"


def capture_files(project_root: Path) -> list[Path]:
    """
    Return every committed capture, in a stable order.

    Args:
        project_root: Repository root.

    Returns:
        Capture paths sorted by name, so two runs load the same stream.

    Raises:
        FileNotFoundError: If the capture directory holds no `.pcap` files.
    """
    found = sorted((project_root / PCAP_DIR).glob("*.pcap"))
    if not found:
        raise FileNotFoundError(f"No captures under {project_root / PCAP_DIR}")
    return found


def raw_packets(project_root: Path, rounds: int) -> list[Any]:
    """
    Read every capture and repeat the whole stream.

    Repeating the concatenation rather than each file in turn keeps the mix
    of protocols interleaved across the run, so no detector sees a long
    homogeneous stretch it would never see on a real link.

    Args:
        project_root: Repository root.
        rounds:       How many times to repeat the concatenated stream.

    Returns:
        Scapy packets in capture order.
    """
    stream: list[Any] = []
    for path in capture_files(project_root):
        stream.extend(rdpcap(str(path)))
    return stream * rounds
