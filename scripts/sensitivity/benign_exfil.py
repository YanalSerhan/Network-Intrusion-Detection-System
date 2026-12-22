"""
The honest transfers and sweeps that look like the attacks.

Data Setup:  Nothing.
Data Input:  None.
Data Output: Negative cases for exfiltration and lateral movement.

The expensive ones sit above the shipped thresholds and happen anyway:
database replication ships eighty megabytes a minute every minute, and a
deployment run touches twenty-six hosts. They are the reason neither
threshold can be lowered on a whim, and the reason precision here is not 1.0.
"""

from sensitivity.case import Case, benign
from sensitivity.hosts import (
    BACKUP_SERVER,
    CLOUD_STORAGE,
    EDGE_SERVER,
    MONITOR,
    WORKSTATION,
    internal_range,
)
from sensitivity.traffic_exfil import FAMILY, SMB_PORT, SNMP_PORT, bulk_transfer, fan_out


def cases() -> list[Case]:
    """Return every benign exfil case."""
    return [
        benign(
            "backup_upload_60mb",
            lambda: bulk_transfer(WORKSTATION, BACKUP_SERVER, 60, 60.0),
            "A nightly backup to an internal server. Over the shipped "
            "threshold, and the detector is documented as not caring where "
            "the bytes went.",
            FAMILY,
        ),
        benign(
            "video_call_25mb",
            lambda: bulk_transfer(WORKSTATION, CLOUD_STORAGE, 25, 60.0),
            "An hour of video conferencing, under the threshold but within "
            "reach of a lowered one.",
            FAMILY,
        ),
        benign(
            "snmp_poll_18_hosts",
            lambda: fan_out(MONITOR, internal_range(18), SNMP_PORT, True, 60.0),
            "A monitoring server polling eighteen devices. Fan-out is its "
            "job, and it is the negative that bounds the lateral threshold.",
            FAMILY,
        ),
        benign(
            "fileserver_clients_30",
            lambda: [
                packet
                for client in internal_range(30, start=150)
                for packet in fan_out(client, [EDGE_SERVER], SMB_PORT, False, 5.0)
            ],
            "Thirty clients reaching one file server: high internal traffic, "
            "but one peer each. A control proving the detector measures "
            "fan-out rather than volume.",
            FAMILY,
        ),
        benign(
            "image_rollout_45mb",
            lambda: bulk_transfer(BACKUP_SERVER, EDGE_SERVER, 45, 50.0),
            "A deployment pushing a container image. Forty-five megabytes, "
            "just under the shipped threshold — the case that stops it being "
            "lowered on a whim.",
            FAMILY,
        ),
        benign(
            "db_replication_80mb",
            lambda: bulk_transfer(BACKUP_SERVER, CLOUD_STORAGE, 80, 55.0),
            "Database replication to an off-site replica: eighty megabytes a "
            "minute, over the shipped threshold, every minute of every day. "
            "The honest transfer that costs the most.",
            FAMILY,
        ),
        benign(
            "patch_agent_inventory_18",
            lambda: fan_out(MONITOR, internal_range(18, start=180), 445, False, 55.0),
            "A patch agent inventorying eighteen hosts over SMB — two under "
            "the shipped threshold, which is the whole margin this detector "
            "has.",
            FAMILY,
        ),
        benign(
            "deployment_sweep_26",
            lambda: fan_out(BACKUP_SERVER, internal_range(26, start=100), 22, False, 45.0),
            "A deployment touching twenty-six hosts in one run: over the "
            "threshold, from infrastructure, and indistinguishable from the "
            "lateral cases by count alone.",
            FAMILY,
        ),
    ]
