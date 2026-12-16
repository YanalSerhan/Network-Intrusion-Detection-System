"""
Replay one capture through Suricata and report its categories.

Suricata runs offline over a capture file with the rule set in
config/suricata/network-defender.rules, writes its findings as EVE JSON, and
this module folds the signature IDs that fired to the shared category
vocabulary. Nothing here needs a network or elevated privileges: it is the
same read-a-file path the project's own replay uses, through a different
engine.
"""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from crossval.taxonomy import SURICATA_SID_CATEGORY, AttackCategory
from network_defender.shared.paths import PROJECT_ROOT

#: The rule set, at Network Defender's own operating points.
RULES_PATH = PROJECT_ROOT / "config" / "suricata" / "network-defender.rules"

#: How long to let one offline replay run before giving up. Offline replays of
#: the sample captures finish in well under a second; this only bounds a hang.
_TIMEOUT_SECONDS = 120


def is_available() -> bool:
    """
    Report whether a Suricata binary is on the path.

    Returns:
        True if ``suricata`` can be run, so callers skip rather than fail when
        the comparison engine is not installed.
    """
    return shutil.which("suricata") is not None


def categories_for(pcap: Path, rules: Path = RULES_PATH) -> set[AttackCategory]:
    """
    Return the attack categories Suricata raises on one capture.

    Args:
        pcap:  The capture file to replay.
        rules: The rule file to load. Defaults to the shipped rule set.

    Returns:
        The categories of the signatures that fired, mapped through
        ``SURICATA_SID_CATEGORY``.

    Raises:
        RuntimeError: If Suricata exits non-zero, so a broken run is a loud
            failure rather than a silent empty result that reads as "detected
            nothing".
    """
    with tempfile.TemporaryDirectory() as raw:
        workdir = Path(raw)
        result = subprocess.run(
            # --runmode single forces in-order, single-threaded processing.
            # The default is multi-threaded, and then a threshold rule near its
            # boundary (a brute force's SYN count against the port-scan window)
            # tips on thread ordering, so the same capture yields different
            # alerts between runs. A committed result has to be reproducible.
            [
                "suricata",
                "-r",
                str(pcap),
                "-S",
                str(rules),
                "-l",
                str(workdir),
                "--runmode",
                "single",
                "-k",
                "none",
            ],
            capture_output=True,
            text=True,
            timeout=_TIMEOUT_SECONDS,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(f"suricata failed on {pcap.name}: {result.stderr.strip()}")
        return _categories_from_eve(workdir / "eve.json")


def _categories_from_eve(eve: Path) -> set[AttackCategory]:
    """
    Read the categories out of a Suricata EVE JSON log.

    Args:
        eve: Path to the eve.json the run wrote.

    Returns:
        The mapped categories of every alert event in the log. A signature
        with no mapping is ignored, so a stray built-in rule cannot invent a
        category.
    """
    if not eve.is_file():
        return set()

    categories: set[AttackCategory] = set()
    for line in eve.read_text(encoding="utf-8").splitlines():
        event = json.loads(line)
        if event.get("event_type") != "alert":
            continue
        sid = event.get("alert", {}).get("signature_id")
        category = SURICATA_SID_CATEGORY.get(sid)
        if category is not None:
            categories.add(category)
    return categories
