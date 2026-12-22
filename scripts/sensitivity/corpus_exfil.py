"""
Volume and fan-out cases: data leaving, and hosts spreading.

Data Setup:  Nothing.
Data Input:  None.
Data Output: Positive cases for exfiltration and lateral movement.

The exfiltration detector is explicit that it has no opinion on destination —
"a backup to cloud storage and a staged archive leaving for an attacker look
identical on the wire" — so `benign_exfil` includes the backup and the
precision figure reflects that decision rather than assuming it away.

The lateral cases vary the service rather than the breadth, so the detector is
shown to count peers rather than to recognise SMB.
"""

from sensitivity.benign_exfil import cases as benign_cases
from sensitivity.case import Case, attack
from sensitivity.hosts import CLOUD_STORAGE, COMPROMISED_HOST, internal_range
from sensitivity.traffic_exfil import FAMILY, SMB_PORT, bulk_transfer, fan_out


def cases() -> list[Case]:
    """Return every volume and fan-out case, positive and negative."""
    return attacks() + benign_cases()


def attacks() -> list[Case]:
    """Return every exfil case a detector should fire on."""
    return [
        attack(
            "exfil_30mb",
            {"DataExfiltrationDetector"},
            lambda: bulk_transfer(COMPROMISED_HOST, CLOUD_STORAGE, 30, 60.0),
            "A staged archive under the shipped 50 MB threshold — the volume "
            "an attacker picks precisely because it is under it.",
            FAMILY,
        ),
        attack(
            "exfil_120mb",
            {"DataExfiltrationDetector"},
            lambda: bulk_transfer(COMPROMISED_HOST, CLOUD_STORAGE, 120, 60.0),
            "A bulk copy well over the shipped threshold, present so the recall "
            "curve has a point that survives raising it.",
            FAMILY,
        ),
        attack(
            "lateral_smb_15",
            {"LateralMovementDetector"},
            lambda: fan_out(COMPROMISED_HOST, internal_range(15), SMB_PORT, False, 60.0),
            "Fifteen internal peers over SMB, under the shipped threshold of "
            "twenty.",
            FAMILY,
        ),
        attack(
            "lateral_smb_40",
            {"LateralMovementDetector"},
            lambda: fan_out(COMPROMISED_HOST, internal_range(40), SMB_PORT, False, 30.0),
            "A compromised host enumerating the segment: forty internal peers in "
            "thirty seconds, twice the shipped threshold.",
            FAMILY,
        ),
        attack(
            "exfil_60mb",
            {"DataExfiltrationDetector"},
            lambda: bulk_transfer(COMPROMISED_HOST, CLOUD_STORAGE, 60, 55.0),
            "Sixty megabytes in a window — just over the shipped threshold, "
            "where the staged archive sits just under it.",
            FAMILY,
        ),
        attack(
            "exfil_250mb",
            {"DataExfiltrationDetector"},
            lambda: bulk_transfer(COMPROMISED_HOST, CLOUD_STORAGE, 250, 50.0),
            "A quarter-gigabyte push: the volume ceiling, so a threshold "
            "raised past the backup upload still catches something.",
            FAMILY,
        ),
        attack(
            "lateral_rdp_25",
            {"LateralMovementDetector"},
            lambda: fan_out(COMPROMISED_HOST, internal_range(25, start=160), 3389, False, 50.0),
            "Twenty-five internal hosts reached over RDP: the same breadth "
            "as the SMB case on a different service, so the detector is "
            "shown to count peers rather than recognise a protocol.",
            FAMILY,
        ),
        attack(
            "lateral_winrm_32",
            {"LateralMovementDetector"},
            lambda: fan_out(COMPROMISED_HOST, internal_range(32, start=100), 5985, False, 40.0),
            "Remote management against thirty-two hosts — the shape of a "
            "credential working its way across a flat network.",
            FAMILY,
        ),
    ]
