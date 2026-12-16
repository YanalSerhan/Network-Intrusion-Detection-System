"""
Replay one capture through Network Defender and report its categories.

Drives the same offline path the CLI's ``replay`` uses -- read the capture,
parse, ingest, evaluate the detector windows -- and collects the alerts that
run raised through the notification hook, not the database, so a run reports
only what this capture produced. The detector names are folded to the shared
category vocabulary before they leave this module.
"""

from pathlib import Path

from crossval.taxonomy import DETECTOR_CATEGORY, AttackCategory
from network_defender.cli.collector import ReplayCollector
from network_defender.sdk.sdk import NetworkDefenderSDK


def categories_for(pcap: Path) -> set[AttackCategory]:
    """
    Return the attack categories Network Defender raises on one capture.

    The evaluation timer is flushed explicitly rather than waited on, so the
    result is deterministic: every detector window is evaluated once after the
    capture is fully ingested, independent of wall-clock timing.

    Args:
        pcap: The capture file to replay.

    Returns:
        The categories of the detectors that fired, mapped through
        ``DETECTOR_CATEGORY``. A detector with no mapping is ignored rather
        than guessed at, which a test on the mapping's totality prevents.
    """
    collector = ReplayCollector()
    sdk = NetworkDefenderSDK.create()
    sdk.start_offline()
    try:
        sdk.register_notification_hook(collector)
        sdk.start_capture_from_pcap(pcap)
        sdk._detection_service.evaluate_detectors()
        return {
            DETECTOR_CATEGORY[alert.rule_triggered]
            for alert in collector.alerts
            if alert.rule_triggered in DETECTOR_CATEGORY
        }
    finally:
        sdk.stop()
